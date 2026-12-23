# SPDX-License-Identifier: AGPL-3.0-or-later
"""The market and the subnet together. Real Move execution, escrow, job board and miners. Only the proofs are stand-ins."""

from hashlib import sha256
import importlib.util
import sys
import threading
import time
import unittest

if any(importlib.util.find_spec(name) is None for name in ("eth_abi", "bittensor", "xxhash")):
    raise unittest.SkipTest("run with uv --with bittensor --with xxhash==3.6.0")

from bittensor.sp_core import Keypair
from test_native_escrow import ROOT, EscrowCase

sys.path.insert(0, str(ROOT / "python"))
from native_engine import MAX_WAITING
from native_worker import await_proof, serve_worker
from ranvier.subnet import miner
from ranvier.subnet.app import App
from ranvier.subnet.board import Board, Server
from ranvier.subnet.client import Client
from ranvier.subnet.ledger import Ledger, Rules, nonce_value
from ranvier.subnet.proofs import Checker, pretend, pretended


class NativeSubnetTest(EscrowCase):
    def test_miners_prove_several_batches_at_once_while_the_market_takes_orders(self):
        self._accept_any_proof()
        market, escrow, alice, _, _ = self._market()
        ledger = Ledger(Rules(), Checker(pretended), lambda number: sha256(b"%d" % number).digest())
        keys = {
            name: Keypair.create_from_uri(f"//{name}") for name in ("board", "app", "one", "two", "three")
        }
        members = {keys[name].ss58_address: uid for uid, name in enumerate(("one", "two", "three"))}
        board = Board(ledger, self.dir / "board")
        server = Server(board, keys["board"], lambda: members, [keys["app"].ss58_address]).start()
        self.addCleanup(server.stop)

        def client(name):
            return Client(server.url, keys["board"].ss58_address, keys[name])

        def prove(folder, task, stop):
            for name, hashed in task["files"].items():
                self.assertEqual(sha256((folder / name).read_bytes()).hexdigest(), hashed)
            # Miners take their time until the test has made all of its trades.
            while not traded.wait(0.5) and not stop.is_set():
                pass
            return pretend(ledger.jobs[task["job"]].statement, nonce_value(task["nonce"]))

        def wait_for(done, message):
            until = time.time() + 600
            while not done():
                self.assertFalse(market.halted, "the worker stopped")
                self.assertLess(time.time(), until, message)
                time.sleep(0.5)

        def proving():
            """Batches that a miner is working on right now, and who does."""
            now = time.time()
            return {
                job.id: {t.hotkey for t in job.tasks if t.running(now)}
                for job in ledger.open
                if job.live(now)
            }

        stopping, traded, threads = threading.Event(), threading.Event(), []

        def start(target, *args, **options):
            threads.append(threading.Thread(target=target, args=args, kwargs=options, daemon=True))
            threads[-1].start()

        asking, miner.ASK_EVERY = miner.ASK_EVERY, 1
        try:
            for name in ("one", "two", "three"):
                start(miner.Miner(client(name), prove, self.dir / name).run, stopping)
            start(App(client("app"), market.data, check=lambda *_: True).run, stopping, every=1)
            start(
                serve_worker,
                market,
                stopping,
                1,
                prove=await_proof,
                parallel=MAX_WAITING,
                waiting=MAX_WAITING,
            )

            # Three batches, one after another, and no proof is finished yet.
            wait_for(lambda: len(proving()) == 1, "the deposits are not being proved")
            self._grant(market, alice)
            wait_for(lambda: len(proving()) == 2, "the grant is not being proved")
            self._swap(market, alice, 20)
            wait_for(lambda: len(proving()) == 3, "the trade is not being proved")
            self.assertEqual(len(set.union(*proving().values())), 3)  # by three different miners
            self._swap(market, alice, 10)  # and the market still takes orders
            self.assertEqual(market.state(alice)["market"]["pending"], 4)
            traded.set()
            wait_for(lambda: not market.state(alice)["market"]["pending"], "not settled")
        finally:
            stopping.set()
            traded.set()
            for thread in threads:
                thread.join(60)
            miner.ASK_EVERY = asking

        head = escrow.chain.call(escrow.info["escrow"], escrow.contract, "headRoot")[0]
        self.assertEqual("0x" + head.hex(), market.ledger()["head"])
        # The browser can check the receipt of an order with nothing but the subnet's proof.
        swap = market.state(alice)["events"][0]
        evidence = market.engine_for(alice).chain_evidence(swap["id"])
        self.assertEqual((swap["type"], swap["proof"]["status"]), ("swap", "settled"))
        self.assertEqual(len(evidence["solidityProof"]), 2 + 2 * 356)


if __name__ == "__main__":
    unittest.main()
