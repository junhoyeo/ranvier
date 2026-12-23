"""The miner: asks the board for work, proves the batch it was given and hands the proof in.

    python -m ranvier.subnet.miner --board URL --board-hotkey ADDRESS --wallet W --hotkey H --prover COMMAND

It only makes outgoing connections. COMMAND is a program that stays running and proves one batch per input line, see
`Prover`. proofs/subnet-prover is the one for NVIDIA GPUs.
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
import logging
import os
from pathlib import Path
import shlex
import signal
import subprocess
import threading
import time

from .client import Client, Refused
from .proofs import GUEST

ASK_EVERY = 5


class Prover:
    """Keeps COMMAND running, because loading the proving key again for every batch would cost time.

    It gets the path of the program to prove as its last argument, and then one line per batch:

        in   {"folder": "...", "nonce": [n, n, n, n]}      the folder holds the three input files
        out  {"proof": "<hex>"} or {"error": "..."}
    """

    def __init__(self, command: list[str]):
        self.command, self.process = command, None

    def __call__(self, folder: Path, task: dict, stop: threading.Event) -> bytes:
        if self.process is None or self.process.poll() is not None:
            # Its own process group, so that stopping it also stops the GPU server that SP1 starts.
            self.process = subprocess.Popen(
                self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, start_new_session=True
            )
        process, done = self.process, threading.Event()

        def watch():
            while not done.wait(0.5):
                if stop.is_set():
                    os.killpg(process.pid, signal.SIGKILL)
                    return

        watcher = threading.Thread(target=watch, daemon=True)
        watcher.start()
        try:
            process.stdin.write(json.dumps(dict(folder=str(folder), nonce=task["nonce"])) + "\n")
            process.stdin.flush()
            for line in process.stdout:
                if line.startswith("{"):
                    answer = json.loads(line)
                    if "error" in answer:
                        raise RuntimeError(answer["error"])
                    return bytes.fromhex(answer["proof"])
            raise RuntimeError("the prover stopped")
        finally:
            done.set()
            watcher.join()


class Miner:
    """`prove(folder, task, stop)` returns the proof, and gives up when `stop` is set."""

    def __init__(self, client: Client, prove, folder: Path):
        self.client, self.prove, self.folder = client, prove, folder
        self.name = client.signer.ss58_address[:8]
        self.nonce, self.stop, self.thread = None, threading.Event(), None
        folder.mkdir(parents=True, exist_ok=True)

    def fetch(self, name: str) -> Path:
        """An input file, named after its hash. The market's state is the large one."""
        path = self.folder / name
        if not path.exists():
            content = self.client.call("GET", f"/v1/files/{name}")
            if sha256(content).hexdigest() != name:
                raise ValueError("the board sent a different file")
            path.write_bytes(content)
        return path

    def step(self) -> None:
        """Ask once. Asking is also the sign of life that keeps the batch ours."""
        task = self.client.json("POST", "/v1/work")["task"]
        nonce = task and task["nonce"]
        if nonce != self.nonce:
            self.drop()
            self.nonce = nonce
            if task:
                self.stop = threading.Event()
                self.thread = threading.Thread(target=self._work, args=(task, self.stop), daemon=True)
                self.thread.start()

    def drop(self) -> None:
        self.stop.set()
        if self.thread:
            self.thread.join()
            self.thread = None

    def _work(self, task, stop):
        job, started = task["job"], time.monotonic()
        try:
            folder = self.folder / job
            folder.mkdir(exist_ok=True)
            for name, hashed in task["files"].items():
                link = folder / name
                link.unlink(missing_ok=True)
                link.symlink_to(self.fetch(hashed).resolve())
            proof = self.prove(folder, task, stop)
            if not stop.is_set():
                self.client.call("POST", f"/v1/proof/{job}", proof)
                logging.info("%s proved %s in %.0f s", self.name, job[:8], time.monotonic() - started)
        except Refused as error:
            logging.warning("%s: %s refused: %s", self.name, job[:8], error)
        except Exception:
            if not stop.is_set():
                logging.exception("%s could not prove %s", self.name, job[:8])

    def run(self, stopping: threading.Event) -> None:
        while not stopping.is_set():
            try:
                self.step()
            except (OSError, ValueError) as error:
                logging.warning("%s cannot reach the board: %s", self.name, error)
            stopping.wait(ASK_EVERY)
        self.drop()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--board", required=True, help="URL of the job board")
    parser.add_argument("--board-hotkey", required=True, help="the board's hotkey address")
    parser.add_argument("--wallet", required=True)
    parser.add_argument("--hotkey", required=True)
    parser.add_argument("--prover", required=True, type=shlex.split)
    parser.add_argument("--data", type=Path, default=Path("subnet-miner"))
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    import bittensor

    signer = bittensor.Wallet(name=args.wallet, hotkey=args.hotkey).hotkey
    miner = Miner(Client(args.board, args.board_hotkey, signer), None, args.data)
    miner.prove = Prover([*args.prover, str(miner.fetch(GUEST).resolve())])
    stopping = threading.Event()
    try:
        miner.run(stopping)
    except KeyboardInterrupt:
        stopping.set()
        miner.drop()


if __name__ == "__main__":
    main()
