"""The market's side: has the subnet prove the batches of a local market.

    python -m ranvier.subnet.app --market DATA --board URL --board-hotkey ADDRESS --wallet W --hotkey H

A market started with `tools/autopilot/native_server.py --data DATA --await-proofs` writes every batch into its own
folder under DATA/proofs. This program posts each one to the job board, all of them at once, and puts the finished proof
into the batch's `verified` folder, where the market picks it up and settles.
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import logging
from pathlib import Path
import shutil
import threading
import time

from .client import Client
from .ledger import FILES
from .proofs import PROGRAM

LIFETIME = 48 * 3600  # the settlement contract takes no proof later than this after the batch was ordered


def proves(statement: bytes, proof: bytes) -> bool:
    from . import groth16

    return groth16.verify(PROGRAM, statement, proof)


class App:
    """`check(statement, proof)` says whether a proof is good. The market asks the contract's verifier again."""

    def __init__(self, client: Client, market: Path, check=proves):
        self.client, self.batches, self.check, self.jobs = client, market / "proofs", check, {}

    def waiting(self) -> list[Path]:
        """The batches that still need a proof, oldest first."""
        found = []
        for folder in self.batches.glob("*"):
            statement = folder / "expected.bin"
            if statement.exists() and not (folder / "verified").exists():
                posted = statement.stat().st_mtime
                # The market writes the statement last, and the folder is named after its hash.
                complete = sha256(statement.read_bytes()).hexdigest() == folder.name
                if complete and time.time() - posted < LIFETIME:
                    found.append((posted, folder))
        return [folder for _, folder in sorted(found)]

    def step(self) -> None:
        for folder in self.waiting():
            statement = (folder / "expected.bin").read_bytes()
            if folder.name not in self.jobs:
                files = {name: (folder / name).read_bytes() for name in FILES}
                self.jobs[folder.name] = self.client.post(statement, files)
                logging.info("posted batch %s", folder.name[:8])
            proof = self.client.proof(self.jobs[folder.name])
            if proof is None:
                continue
            if not self.check(statement, proof):
                raise ValueError(f"the board returned a wrong proof for batch {folder.name}")
            self.deliver(folder, statement, proof)
            logging.info("batch %s is proved", folder.name[:8])

    @staticmethod
    def deliver(folder: Path, statement: bytes, proof: bytes) -> None:
        part = folder / "verified.part"
        shutil.rmtree(part, ignore_errors=True)
        part.mkdir()
        (part / "public-values.bin").write_bytes(statement)
        (part / "solidity-proof.bin").write_bytes(proof)
        (part / "solidity-vk.txt").write_text(PROGRAM)
        part.rename(folder / "verified")

    def run(self, stopping: threading.Event, every: float = 3) -> None:
        while not stopping.is_set():
            try:
                self.step()
            except (OSError, ValueError) as error:
                logging.warning("Trying again: %s", error)
            stopping.wait(every)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--market", type=Path, required=True, help="the market's --data folder")
    parser.add_argument("--board", required=True, help="URL of the job board")
    parser.add_argument("--board-hotkey", required=True, help="the board's hotkey address")
    parser.add_argument("--wallet", required=True)
    parser.add_argument("--hotkey", required=True, help="has to be one of the board's --app hotkeys")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    import bittensor

    signer = bittensor.Wallet(name=args.wallet, hotkey=args.hotkey).hotkey
    stopping = threading.Event()
    try:
        App(Client(args.board, args.board_hotkey, signer), args.market).run(stopping)
    except KeyboardInterrupt:
        stopping.set()


if __name__ == "__main__":
    main()
