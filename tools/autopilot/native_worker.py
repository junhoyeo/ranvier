# SPDX-License-Identifier: AGPL-3.0-or-later
"""One ordered, resumable RVNM settlement line per NativeStrategy deployment.

Batches are ordered on chain and settled one after another. The proofs in between are independent, so any number of
them can be made at the same time, and new orders keep running meanwhile.
"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import dataclass
import fcntl
import hashlib
import json
import logging
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time

from eth_abi import encode
from eth_utils import keccak
from engine import ROOT, encoded, require
from native_frames import MAX_BATCH, check_replay, inputs, materialize, order_digest, raw
from native_queue import publisher_lock

RUNNER = ROOT / "target/native-market/native-market"
GUEST = ROOT / "target/native-market/ranvier-native-market"
SUPERVISOR = ROOT / "tools/recursive-integration/run_proof.py"
KEY = "0x00851406273fdc93ca000efec792d59fbc20cd1c6dadde825dfed0df00004b5b"
GUEST_HASH = "3da5f39a1f36a2812b43f199ec6cb7ceaac924f70bf9ce180a24110f0256bd7f"
ATTEMPT_LIMIT = 40 * 3600
CHAIN_TTL = 48 * 3600
CPU_WAITING = 4  # one proof takes about seven hours on an M1 Max, and all of them have to fit into CHAIN_TTL


def program_key():
    require(hashlib.sha256(GUEST.read_bytes()).hexdigest() == GUEST_HASH, "Unexpected RVNM guest")
    key = subprocess.check_output([RUNNER, "--vkey", GUEST], text=True, timeout=180).strip()
    require(key == KEY, "Unexpected RVNM verification key")
    return key


def _save(market, batch_id, status, **changes):
    with market.write():
        current = market.conn.execute("SELECT details FROM batches WHERE id=?", (batch_id,)).fetchone()
        details = {**json.loads(current[0]), **changes, "status": status}
        market.conn.execute(
            "UPDATE batches SET status=?,details=? WHERE id=?", (status, encoded(details), batch_id)
        )
        market.conn.execute("UPDATE events SET proof=? WHERE batch=?", (encoded(details), batch_id))
        return details


@dataclass
class Batch:
    id: int
    root: Path
    public: bytes
    details: dict
    anchored: bool = False
    receipt: dict | None = None  # set once the contract has accepted the proof

    @property
    def start(self):
        return int.from_bytes(self.public[40:48], "big")

    @property
    def end(self):
        """Where the next batch has to begin: version, state root and consumed deposits."""
        return (
            self.start + int.from_bytes(self.public[6:8], "big"),
            self.public[80:112],
            self.details["consumedDeposits"],
        )


def _frames(market, first, last):
    frames = inputs(market.conn, first, last, market.instance)
    public = frames["expected.bin"]
    root = market.data / "proofs" / hashlib.sha256(public).hexdigest()
    materialize(root, frames)
    return root, public


def seal(market, window):
    """Close the open window when it is due. Earlier batches may still be waiting for their proofs."""
    with market.write():
        if market.escrow.state(market.maker)["frozen"] or market._blocked():
            return
        market._sync()
        queued = market.conn.execute(
            "SELECT id,payload FROM events WHERE batch IS NULL ORDER BY id LIMIT ?", (MAX_BATCH,)
        ).fetchall()
        if not queued:
            return
        first, last = queued[0]["id"], queued[-1]["id"]
        events = [json.loads(q["payload"]) for q in queued]
        elapsed = market.escrow.touch() - events[0]["executedAt"]
        if (len(queued) < MAX_BATCH - 2 and elapsed < window) or not any(ev["ok"] for ev in events):
            return
        root, public = _frames(market, first, last)
        details = dict(
            kind="native",
            status="queued",
            programKey=KEY,
            statementSha256=root.name,
            firstEvent=first,
            lastEvent=last,
            orderDigest=order_digest(public),
        )
        batch_id = market.conn.execute(
            "INSERT INTO batches(first_event,last_event,digest,status,details) VALUES(?,?,?,?,?)",
            (first, last, root.name, "queued", encoded(details)),
        ).lastrowid
        market.conn.execute(
            "UPDATE events SET batch=?,proof=? WHERE id BETWEEN ? AND ?",
            (batch_id, encoded(details), first, last),
        )
        return Batch(batch_id, root, public, details)


def resume(market):
    """Rebuild every sealed, unsettled batch from the journal. A restart always selects the same ranges."""
    line = []
    with market.write():
        for row in market.conn.execute(
            "SELECT * FROM batches WHERE status!='settled' ORDER BY id"
        ).fetchall():
            root, public = _frames(market, row["first_event"], row["last_event"])
            require(root.name == row["digest"], "Journal changed after sealing")
            details = json.loads(row["details"])
            require(
                details["statementSha256"] == root.name
                and details["orderDigest"] == order_digest(public)
                and details["programKey"] == KEY,
                "Sealed batch mismatch",
            )
            line.append(Batch(row["id"], root, public, details))
    return line


def _call(escrow, method, *args):
    return escrow.chain.call(escrow.info["escrow"], escrow.contract, method, list(args))[0]


def publishing(chain):
    return publisher_lock(chain) if chain is not None else nullcontext()


def _on_chain(escrow, public):
    return _call(escrow, "acceptedBatches", hashlib.sha256(public).digest())


def _slot(escrow, digest):
    """Position and contents of this order among the anchors that wait for settlement."""
    first = _call(escrow, "nextAnchor")
    for index in range(first, _call(escrow, "anchorEnd")):
        fixed, stamp, block = escrow.chain.call(escrow.info["escrow"], escrow.contract, "anchors", [index])
        if fixed == raw(digest):
            return index - first, stamp, block


def anchor(market, public, digest, before, position):
    """Fix this batch's order on chain. `before` is the end of the previous batch, settled or not."""
    e = market.escrow
    version, root, consumed = before
    require(
        not e.state(market.maker)["frozen"]
        and int.from_bytes(public[40:48], "big") == version
        and public[48:80] == root,
        "Settlement no longer extends this checkpoint",
    )
    pending = {entry["index"]: entry for entry in e.deposits(consumed)}
    for offset in range(112, len(public), 117):
        owner = "0x" + public[offset + 1 : offset + 21].hex()
        require(owner in market.allow or owner == market.maker, "Unknown wallet")
        if public[offset] == 1:
            consumed += 1
            row = pending.get(consumed)
            require(
                row
                and row["owner"].lower() == owner
                and encode_record(row) == public[offset + 21 : offset + 45],
                "Deposit differs from finalized escrow",
            )
    first, last = (int.from_bytes(public[at : at + 8], "big") for at in (157, len(public) - 72))
    if not _slot(e, digest):
        require(e.touch() <= first + 580, "Expired before precommit")
    with publishing(getattr(e.chain, "directory", None)):
        receipt = e.anchor(digest)
    place, stamp, block = _slot(e, digest) or (None, 0, None)
    require(
        place == position
        and block == receipt["block"]
        and stamp - 600 <= first <= last <= stamp
        and e.now() < stamp + CHAIN_TTL,
        "Anchor disagrees with proof window or expired",
    )
    return dict(anchor=receipt, anchorAt=stamp, consumedDeposits=consumed)


def encode_record(row):
    return b"".join(row[k].to_bytes(8, "big") for k in ("index", "usdc", "btc"))


def _run(command, stopping):
    # The supervisor has a separate process group; SIGINT triggers its child cleanup.
    process = subprocess.Popen(command, start_new_session=True)
    try:
        while process.poll() is None:
            if stopping.wait(1):
                raise InterruptedError("Stopping proof worker")
        if process.returncode:
            raise subprocess.CalledProcessError(process.returncode, command)
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
            process.wait(timeout=20)


def _prove(root, stopping):
    out = root / "verified"
    if not out.exists():
        attempts = root / "attempts"
        attempts.mkdir(exist_ok=True)
        attempt = attempts / str(time.time_ns())
        new = attempt / "result"
        paths = [root / name for name in ("parent.bcs", "batch.bcs", "instance.bin")]
        expected = root / "expected.bin"
        command = [sys.executable, SUPERVISOR, "--attempt", attempt, "--wall-seconds", str(ATTEMPT_LIMIT)]
        for path in [GUEST, expected, *paths]:
            command.extend(["--input", path])
        command.extend(["--", RUNNER, "--prove", GUEST, expected, new, *paths])
        _run(command, stopping)
        stats = json.loads((attempt / "receipt.json").read_text())
        require(stats["inputs_unchanged"] and stats["exit_code"] == 0, "Incomplete proof attempt")
        new.rename(out)
    return out


def await_proof(root, stopping):
    """Wait until another program has put the proof into the batch's folder, as python/ranvier/subnet/app.py does."""
    while not (root / "verified").is_dir():
        if stopping.wait(1):
            raise InterruptedError("Stopping proof worker")


def verify(escrow, root, public):
    out = root / "verified"
    require(
        (root / "expected.bin").read_bytes() == public == (out / "public-values.bin").read_bytes()
        and (out / "solidity-vk.txt").read_text().strip() == KEY,
        "Wrong proven statement",
    )
    if (out / "proof.bin").exists():  # made on this machine, so there is a copy in the SDK's own format
        subprocess.run(
            [RUNNER, "--verify", GUEST, root / "expected.bin", out / "proof.bin"], check=True, timeout=300
        )
    proof = (out / "solidity-proof.bin").read_bytes()
    require(len(proof) == 356, "Invalid Groth16 envelope")
    escrow.check_proof(public, proof)
    return proof


def settle(market, public, proof, consumed):
    e = market.escrow
    digest = hashlib.sha256(public).hexdigest()
    receipt_file = market.data / f"native-submit-{digest}.json"
    if _on_chain(e, public):
        require(
            receipt_file.with_suffix(".submitted.json").exists(),
            "Reconcile a third-party publication separately",
        )
    with publishing(getattr(e.chain, "directory", None)):
        receipt = e.submit(public, proof)
    end = int.from_bytes(public[40:48], "big") + int.from_bytes(public[6:8], "big")
    state = e.state(market.maker)
    require(
        _on_chain(e, public)
        and raw(state["headRoot"]) == public[80:112]
        and state["headVersion"] == end
        and state["consumedDepositCount"] == consumed,
        "Settlement head mismatch",
    )
    accepted = [
        log
        for log in json.loads(receipt_file.read_text())["logs"]
        if log["address"].lower() == e.info["escrow"].lower()
        and log["topics"]
        == [
            "0x" + keccak(text="Accepted(bytes32,bytes32,uint64,uint64)").hex(),
            "0x" + digest,
            "0x" + public[80:112].hex(),
        ]
    ]
    require(
        len(accepted) == 1 and raw(accepted[0]["data"], 64) == encode(["uint64", "uint64"], [end, consumed]),
        "Settlement event mismatch",
    )
    for pos in range(112, len(public), 117):
        if public[pos] != 5:
            continue
        owner = "0x" + public[pos + 1 : pos + 21].hex()
        nonce = int.from_bytes(public[pos + 21 : pos + 29], "big")
        claim = _call(e, "withdrawalClaimId", owner, nonce)
        u, b, _ = e.chain.call(e.info["escrow"], e.contract, "withdrawalClaims", [claim])
        require(u.to_bytes(8, "big") + b.to_bytes(8, "big") == public[pos + 29 : pos + 45], "Payout mismatch")
    return receipt


def _confirmed(escrow, tx):
    if escrow.info["chainId"] == 31337:
        return True
    rpc = escrow.chain.node.rpc
    finalized = rpc("chain_getHeader", rpc("chain_getFinalizedHead"))
    if int(finalized["number"], 16) < tx["block"]:
        return False
    block = rpc("eth_getBlockByNumber", hex(tx["block"]), False)
    require(block["hash"] == tx["blockHash"], "Settlement block is no longer canonical")
    return True


def prove_here(root, stopping):
    """Prove on this machine's CPU. Every market on it shares one slot."""
    slot = Path(os.environ.get("RANVIER_PROVER_LOCK", ROOT / "target/native-market/prover.lock"))
    require(slot.is_absolute(), "Use an absolute prover lock path")
    slot.parent.mkdir(parents=True, exist_ok=True)
    with slot.open("a") as lease:
        while True:
            try:
                fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if stopping.wait(3):
                    raise InterruptedError("Stopping proof worker") from None
        try:
            _prove(root, stopping)
        finally:
            fcntl.flock(lease, fcntl.LOCK_UN)


class Settlement:
    """Order, prove and settle a market's batches. Only the proofs run on other threads."""

    def __init__(self, market, prove=prove_here, parallel=1):
        require(market.escrow.info["programKey"] == KEY, "Wrong deployment program key")
        self.market, self.escrow, self.prove = market, market.escrow, prove
        self.pool = ThreadPoolExecutor(max_workers=parallel)
        self.stop_proofs = threading.Event()
        self.proofs = {}
        self.line = resume(market)

    def _save(self, batch, status, **changes):
        batch.details = _save(self.market, batch.id, status, **changes)

    def _anchor(self, batch):
        """Fix the order of a sealed batch behind the ones before it."""
        if batch.anchored:
            return
        if not _on_chain(self.escrow, batch.public):
            check_replay(self.market.binary, batch.root, batch.public)
            earlier = self.line[: self.line.index(batch)]
            if earlier:
                before = earlier[-1].end
            else:
                head = self.escrow.state(self.market.maker)
                before = head["headVersion"], raw(head["headRoot"]), head["consumedDepositCount"]
            position = sum(not _on_chain(self.escrow, other.public) for other in earlier)
            fixed = anchor(self.market, batch.public, batch.details["orderDigest"], before, position)
            self._save(batch, "proving", **fixed)
        batch.anchored = True

    def _proof(self, batch):
        if not (batch.root / "verified").is_dir():
            self.prove(batch.root, self.stop_proofs)
        return verify(self.escrow, batch.root, batch.public)

    def _settle(self, batch):
        """Settle the first batch in line. True once the chain has confirmed it."""
        if batch.receipt is None:
            proof = self.proofs[batch.id].result()
            self._save(batch, "proven", proofSha256=hashlib.sha256(proof).hexdigest())
            batch.receipt = settle(self.market, batch.public, proof, batch.details["consumedDeposits"])
            if self.escrow.info["chainId"] == 42:
                self._save(batch, "included", **batch.receipt)
        if not _confirmed(self.escrow, batch.receipt):
            return False
        confirmation = "private-node" if self.escrow.info["chainId"] == 42 else "local-block"
        self._save(batch, "settled", **batch.receipt, confirmation=confirmation)
        return True

    def order(self, window):
        """Fix every sealed order on chain, then the open window if it is due."""
        for batch in self.line:
            self._guard(batch, self._anchor)
        new = seal(self.market, window)
        if new:
            self.line.append(new)
            self._guard(new, self._anchor)

    def step(self, window):
        """Do whatever is possible now without waiting for a proof."""
        self.order(window)
        for batch in self.line:
            if batch.id not in self.proofs:
                self.proofs[batch.id] = self.pool.submit(self._proof, batch)
            if self.proofs[batch.id].done():
                self._guard(batch, lambda batch: self.proofs[batch.id].result())
        while self.line and self.proofs[self.line[0].id].done():
            if not self._guard(self.line[0], self._settle):
                break
            del self.proofs[self.line.pop(0).id]

    def _guard(self, batch, action):
        """No later batch can settle once one has failed, so name the one that did."""
        try:
            return action(batch)
        except InterruptedError:
            raise
        except Exception:
            self._save(batch, "failed")
            raise

    def close(self, *, clean):
        """Stop the proofs. A clean stop first fixes the open orders, so they still settle after a long pause."""
        try:
            if clean:
                self.order(0)
        except Exception:
            logging.exception("Open orders are not anchored: restart within ten minutes to settle them")
        finally:
            self.stop_proofs.set()
            self.pool.shutdown(cancel_futures=True)
            for batch in self.line:
                if batch.details["status"] in ("queued", "proving"):
                    self._save(batch, "held")


def serve_worker(market, stopping, window, *, prove=prove_here, parallel=1, waiting=CPU_WAITING):
    settlement, market.waiting_limit = None, waiting
    try:
        settlement = Settlement(market, prove, parallel)
        while not stopping.is_set():
            settlement.step(window)
            stopping.wait(3)
    except Exception:
        market.halted = True
        logging.exception("RVNM settlement paused: reconcile sealed inputs and restart to resume")
    finally:
        if settlement:
            settlement.close(clean=stopping.is_set() and not market.halted)
