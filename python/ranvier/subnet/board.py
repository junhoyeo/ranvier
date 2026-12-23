"""The job board: takes batches in, shares them out, collects proofs and keeps the public log.

    python -m ranvier.subnet.board --network test --netuid N --wallet W --hotkey H --app ADDRESS --guest FILE

Miners and apps connect to it, so a rented GPU needs no open port. Requests are signed with the Bittensor SDK's
`btauth/1`. The board has little to decide: `ledger.py` fixes who gets what, and every validator checks it.
"""

from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import re
import threading
import time

from . import beacon
from .ledger import FILES, Broken, Ledger, Rules, nonce_value, published, require
from .proofs import GUEST, Checker

RECENT = 20  # a miner takes part in a draw if it asked for work this many seconds ago or less
SILENT = 45  # a miner that has not asked for this long is taken for dead, and its batch goes to another
TRIES = 3  # wrong proofs a miner may hand in for one batch, because each takes a second to check
MAX_BODY = 12 * 1024 * 1024
PAGE = 500


class Board:
    """The ledger, the files of the batches, and when each miner was last heard of."""

    def __init__(self, ledger: Ledger, folder: Path | None = None, silent: float = SILENT):
        self.ledger, self.folder, self.silent = ledger, folder, silent
        self.lock, self.events = threading.RLock(), []
        self.seen, self.started, self.wrong = {}, None, Counter()
        if folder:
            (folder / "files").mkdir(parents=True, exist_ok=True)
            log = folder / "log.jsonl"
            ledger.trusted = True
            for line in log.read_text().splitlines() if log.exists() else ():
                self.events.append(ledger.apply(json.loads(line)))
            ledger.trusted = False
            self.log = log.open("a")

    def prepare(self, now: float) -> None:
        """Fetch a random round that is due. Call it before taking the lock, because the network can be slow."""
        pending = self.ledger.pending
        if pending and now >= published(pending[0]):
            self.ledger.beacon(pending[0])

    def _append(self, now: float, name: str, /, **fields) -> dict:
        event = self.ledger.apply(self.ledger.event(now, name, **fields))
        self.events.append(event)
        if self.folder:
            self.log.write(json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n")
            self.log.flush()
            os.fsync(self.log.fileno())
        return event

    def keep(self, content: bytes) -> str:
        """Store a file under its hash, so that miners can fetch it."""
        name = sha256(content).hexdigest()
        path = self.folder / "files" / name
        if not path.exists():
            part = path.with_suffix(f".{threading.get_ident()}")
            part.write_bytes(content)
            part.rename(path)
        return name

    def post(self, statement: bytes, files: dict[str, bytes], now: float) -> str:
        """Add a batch. The same batch posted twice is the same job."""
        store = self.keep if self.folder else lambda content: sha256(content).hexdigest()
        names = {name: store(files[name]) for name in FILES}
        job = self.ledger.job_id(statement.hex(), names)
        self.prepare(now)
        with self.lock:
            if job not in self.ledger.jobs:
                self._append(now, "job", statement=statement.hex(), files=names)
        return job

    def poll(self, hotkey: str, now: float):
        """A miner asks for its work. Asking also says that it is still there."""
        self.prepare(now)
        with self.lock:
            self.seen[hotkey] = now
            self.ledger.advance(now)
            return self.ledger.current(hotkey, now)

    def submit(self, job: str, hotkey: str, proof: bytes, now: float) -> dict:
        self.prepare(now)
        with self.lock:
            task = self.ledger.current(hotkey, now)
            require(task and task.job.id == job, "this batch was not given to this miner, or it is too late")
            require(self.wrong[hotkey, task.nonce] < TRIES, "too many wrong proofs")
        # The slow part, outside the lock. The ledger asks again, and then the answer is remembered.
        if not self.ledger.check(task.job.statement, nonce_value(task.nonce), proof):
            self.wrong[hotkey, task.nonce] += 1
            raise Broken("the proof does not verify")
        with self.lock:
            return self._append(now, "proof", job=job, hotkey=hotkey, proof=proof.hex())

    def tick(self, now: float) -> None:
        """Replace silent miners, then share out what is waiting. Call it every second or so."""
        self.prepare(now)
        with self.lock:
            ledger = self.ledger
            ledger.advance(now)
            self.started = self.started or now
            for task in [task for job in ledger.open for task in job.tasks]:
                heard = max(self.seen.get(task.hotkey, 0), self.started)
                if task.running(now) and not task.silent and now - heard > self.silent:
                    self._append(now, "silent", job=task.job.id, hotkey=task.hotkey)
            if ledger.pending:
                return
            names = sorted(name for name, at in self.seen.items() if now - at <= RECENT)
            if not ledger.open:
                names = [name for name in names if not ledger.current(name, now)]
            plan = ledger.plan(names, now)
            if (
                (plan.idle and ledger.proven)
                or any(ledger.takers(plan, job, now) for job in plan.first)
                or any(ledger.takers(plan, job, now, extra=True) for job in plan.extra)
            ):
                self._append(now, "draw", **{"from": names})


class Server:
    """HTTP around a board. `members()` returns the registered hotkeys, `apps` the ones that may post batches."""

    def __init__(self, board: Board, signer, members, apps=(), host="127.0.0.1", port=0):
        self.board, self.signer, self.members, self.apps = board, signer, members, frozenset(apps)
        self.http = ThreadingHTTPServer((host, port), self._handler())
        self.http.daemon_threads = True
        self.stopping, self.threads = threading.Event(), []

    @property
    def url(self) -> str:
        return "http://{}:{}".format(*self.http.server_address[:2])

    def start(self) -> Server:
        for target in (self.http.serve_forever, self._run):
            self.threads.append(threading.Thread(target=target, daemon=True))
            self.threads[-1].start()
        return self

    def stop(self) -> None:
        self.stopping.set()
        self.http.shutdown()
        self.http.server_close()
        for thread in self.threads:
            thread.join(timeout=10)

    def _run(self):
        while not self.stopping.wait(0.5):
            try:
                self.board.prepare(time.time())
                self.board.tick(time.time())  # look at the clock again, because that may have taken a while
            except Exception:
                logging.exception("The board skipped a turn")

    def _handler(self):
        from bittensor import http_auth

        server, board = self, self.board
        store = http_auth.InMemoryNonceStore()

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 60

            def log_message(self, *args):
                pass

            def do_GET(self):
                self.answer(b"")

            def do_POST(self):
                length = self.headers.get("Content-Length", "")
                if not re.fullmatch("[0-9]{1,9}", length) or int(length) > MAX_BODY:
                    self.close_connection = True
                    return self.reply(413, dict(error="body too large"))
                self.answer(self.rfile.read(int(length)))

            def reply(self, status, value):
                kind = "application/octet-stream" if isinstance(value, bytes) else "application/json"
                body = value if isinstance(value, bytes) else json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def answer(self, body):
                try:
                    status, value = 200, self.route(body)
                except http_auth.AuthError as error:
                    status, value = 401, dict(error=str(error))
                except PermissionError as error:
                    status, value = 403, dict(error=str(error))
                except (KeyError, FileNotFoundError):
                    status, value = 404, dict(error="not found")
                except beacon.Unavailable as error:
                    status, value = 503, dict(error=str(error))
                except (ValueError, TypeError) as error:
                    status, value = 400, dict(error=str(error))
                self.reply(status, value)

            def caller(self, body, allowed):
                """The hotkey that signed this request, if it is one of `allowed`."""
                who = http_auth.verify(
                    dict(self.headers),
                    body,
                    method=self.command,
                    path=self.path,
                    self_hotkey_ss58=server.signer.ss58_address,
                    expected_crypto_type=1,
                    nonce_store=store,
                ).hotkey_ss58
                if who not in allowed:
                    raise PermissionError("this hotkey is not registered")
                return who

            def route(self, body):
                now, request = time.time(), f"{self.command} {self.path}"
                if match := re.fullmatch(r"GET /v1/log\?from=([0-9]{1,12})", request):
                    with board.lock:
                        first = int(match[1])
                        page = board.events[first : first + PAGE]
                        n, head = board.ledger.n, board.ledger.head
                    # The head is signed, so a board that shows two histories can be caught.
                    signature = bytes(server.signer.sign(f"ranvier/log/1\n{n}\n{head}".encode()))
                    return dict(events=page, n=n, head=head, signature=signature.hex())
                if match := re.fullmatch(r"GET /v1/jobs/([0-9a-f]{64})", request):
                    with board.lock:
                        job = board.ledger.jobs[match[1]]
                        return dict(job=job.id, miners=job.live(now), proof=job.proof and job.proof.hex())
                if request == "POST /v1/jobs":
                    self.caller(body, server.apps)
                    batch = json.loads(body)
                    files = {name: bytes.fromhex(batch["files"][name]) for name in FILES}
                    return dict(job=board.post(bytes.fromhex(batch["statement"]), files, now))
                if request == "POST /v1/work":
                    task = board.poll(self.caller(body, server.members()), now)
                    if not task:
                        return dict(task=None)
                    left = round(task.deadline - now, 1)
                    return dict(
                        task=dict(job=task.job.id, new=task.new, files=task.job.files, nonce=task.nonce, left=left)
                    )
                if match := re.fullmatch(r"GET /v1/files/([0-9a-f]{64})", request):
                    self.caller(body, server.members())
                    return (board.folder / "files" / match[1]).read_bytes()
                if match := re.fullmatch(r"POST /v1/proof/([0-9a-f]{64})", request):
                    return dict(accepted=board.submit(match[1], self.caller(body, server.members()), body, now)["n"])
                raise KeyError(request)

        return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--network", default="test")
    parser.add_argument("--netuid", type=int, required=True)
    parser.add_argument("--wallet", required=True)
    parser.add_argument("--hotkey", required=True)
    parser.add_argument("--app", action="append", default=[], help="hotkey address that may post batches")
    parser.add_argument("--guest", type=Path, required=True, help="the program that miners prove with")
    parser.add_argument("--data", type=Path, default=Path("subnet-board"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8791)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    import bittensor

    from .chain import Chain

    board = Board(Ledger(Rules(), Checker(), beacon.randomness), args.data)
    if board.keep(args.guest.read_bytes()) != GUEST:
        parser.error("this is not the program whose proofs the settlement contract accepts")
    signer = bittensor.Wallet(name=args.wallet, hotkey=args.hotkey).hotkey
    chain = Chain(args.network, args.netuid)
    server = Server(board, signer, chain.members, args.app, args.host, args.port).start()
    logging.info("Job board of subnet %d at %s, hotkey %s", args.netuid, server.url, signer.ss58_address)
    try:
        server.threads[0].join()
    except KeyboardInterrupt:
        server.stop()


if __name__ == "__main__":
    main()
