"""The validator: replays the board's public log, checks every proof itself and sets the weights.

python -m ranvier.subnet.validator --board URL --board-hotkey ADDRESS --network test --netuid N --wallet W --hotkey H
"""

from __future__ import annotations

import argparse
import logging
import threading
import time

from . import beacon
from .client import Client
from .ledger import Broken, Ledger, Rules, require
from .proofs import Checker


CLOCK = 120  # seconds by which the board may be wrong about the time of an event
LATE = 60  # seconds to wait after an epoch, so that every validator sees the last proofs before it scores them


class Validator:
    """Follows one board. It takes the board's word for when something happened, within `CLOCK`, and for nothing else."""

    def __init__(self, client: Client, rules: Rules = Rules(), check=None, randomness=beacon.randomness):
        self.client, self.ledger, self.broken = client, Ledger(rules, check or Checker(), randomness), None
        self.followed = 0.0  # when this validator last had the whole log

    def follow(self, now: float) -> None:
        """Apply what is new in the log. After an event that breaks a rule, nothing from this board counts any more."""
        rules = self.ledger.rules
        while not self.broken:
            page = self.client.log(self.ledger.n)
            for event in page["events"]:
                try:
                    t = event["t"] / 1000
                    require(self.followed - CLOCK < t < now + CLOCK, "this event did not happen when it says")
                    # Older proofs no longer change anybody's pay, so a new validator does not have to check them.
                    self.ledger.trusted = t < now - (rules.memory + 2) * rules.epoch
                    self.ledger.apply(event)
                except (Broken, KeyError, TypeError) as error:
                    self.broken = f"event {self.ledger.n}: {error}"
                    logging.error("The board broke a rule, %s", self.broken)
                    return
            if self.ledger.n >= page["n"] or not page["events"]:
                if self.ledger.n == page["n"] and self.ledger.head != page["head"]:
                    self.broken = "the signed head does not match the log"
                self.followed = now
                return

    def last_epoch(self, now: float) -> float:
        """Every validator scores the same stretch of time, so their weights agree."""
        return now // self.ledger.rules.epoch * self.ledger.rules.epoch

    def run(self, chain, wallet, stopping: threading.Event, every: float = 15) -> None:
        paid = 0.0
        while not stopping.is_set():
            try:
                now = time.time()
                self.follow(now)
                end = self.last_epoch(now - LATE)
                if end > paid:
                    weights = chain.set_weights(wallet, self.ledger.scores(end))
                    paid = end
                    logging.info("weights for the epoch that ended at %d: %s", paid, weights)
            except Exception as error:
                logging.warning("The validator will try again: %s: %s", type(error).__name__, error)
            stopping.wait(every)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--board", required=True, help="URL of the job board")
    parser.add_argument("--board-hotkey", required=True, help="the board's hotkey address")
    parser.add_argument("--network", default="test")
    parser.add_argument("--netuid", type=int, required=True)
    parser.add_argument("--wallet", required=True)
    parser.add_argument("--hotkey", required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    import bittensor

    from .chain import Chain

    wallet = bittensor.Wallet(name=args.wallet, hotkey=args.hotkey)
    stopping = threading.Event()
    try:
        Validator(Client(args.board, args.board_hotkey)).run(Chain(args.network, args.netuid), wallet, stopping)
    except KeyboardInterrupt:
        stopping.set()


if __name__ == "__main__":
    main()
