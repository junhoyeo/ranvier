# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Live local-RVNM regression coverage; no RPC, escrow, or production keys."""

import importlib.util
import os
import sys
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

if importlib.util.find_spec("eth_account") is None:
    raise unittest.SkipTest("run with uv --with eth-account==0.13.7")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/autopilot"))

from eth_account import Account  # noqa: E402
from eth_account.messages import encode_typed_data  # noqa: E402
from engine import Invalid  # noqa: E402
from native_engine import Market, NATIVE, PACKAGES  # noqa: E402
from native_frames import check_replay, inputs, materialize  # noqa: E402

BIN = Path(os.environ.get("RANVIER_NATIVE_BINARY", NATIVE))
ARTIFACTS = Path(os.environ.get("RANVIER_NATIVE_PACKAGES", PACKAGES))


@unittest.skipUnless(BIN.is_file() and ARTIFACTS.is_dir(), "requires local RVNM runner and package artifacts")
class NativeEngineTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="ranvier-native-engine-"))
        self.now = 1_900_000_000
        self.alice = Account.create("rvnm-engine-alice")
        self.bob = Account.create("rvnm-engine-bob")
        self.market = Market(
            self.root,
            binary=BIN,
            packages=ARTIFACTS,
            capacity=2,
            owners=[self.alice.address, self.bob.address],
            clock=lambda: self.now,
        )

    def tearDown(self):
        self.market.close()
        shutil.rmtree(self.root)

    def _post(self, account, route, body, key=None):
        owner = account if isinstance(account, str) else account.address
        return self.market.post(owner.lower(), route, body, key)

    def _sign(self, account, typed):
        return "0x" + account.sign_message(encode_typed_data(full_message=typed)).signature.hex()

    def _grant(self, account, *, budget=400, cap=100, daily=100):
        owner = account.address.lower()
        typed = self._post(
            owner,
            "mandates/prepare",
            {
                "owner": owner,
                "action": "Grant",
                "budget": budget,
                "cap": cap,
                "daily": daily,
                "slippageBps": 50,
                "duration": 48,
            },
        )["typedData"]
        return self._post(
            owner,
            "mandates",
            {"typedData": typed, "signature": self._sign(account, typed)},
            "grant-key-" + str(typed["message"]["nonce"]),
        )

    def _revoke(self, account):
        owner = account.address.lower()
        typed = self._post(
            owner,
            "mandates/prepare",
            {
                "owner": owner,
                "action": "Revoke",
                "budget": 400,
                "cap": 100,
                "daily": 100,
                "slippageBps": 50,
                "duration": 24,
            },
        )["typedData"]
        return self._post(
            owner,
            "mandates",
            {"typedData": typed, "signature": self._sign(account, typed)},
            "revoke-key-" + str(typed["message"]["nonce"]),
        )

    def _quote(self, account, amount=100):
        owner = account if isinstance(account, str) else account.address.lower()
        state = self.market.state(owner)
        quote = self._post(
            account,
            "quotes",
            {
                "type": "swap",
                "amount": amount,
                "nonce": state["nonce"],
                "actionNonce": state["actionNonce"],
                "head": state["head"],
            },
        )
        self.assertGreaterEqual(quote["budgetLeft"], 0)
        return {
            "type": "swap",
            "nonce": quote["nonce"],
            "actionNonce": quote["actionNonce"],
            "head": quote["head"],
            "amount": amount,
            "expectedOutput": quote["output"],
            "round": quote["round"],
            "quoteExpiresAt": quote["expiresAt"],
        }

    def _swap(self, account, body, key):
        return self._post(account, "actions", body, key)

    def test_two_vault_shared_pool_stale_quote_limits_regrant_revoke_withdraw_and_idempotency(self):
        alice, bob = self.alice.address.lower(), self.bob.address.lower()
        funded = self._post(alice, "deposits", {"usdc": 500_000_000, "btc": 0}, "alice-fund")
        repeat = self._post(alice, "deposits", {"usdc": 500_000_000, "btc": 0}, "alice-fund")
        self.assertEqual(funded["submittedId"], repeat["submittedId"])
        self._post(bob, "deposits", {"usdc": 500_000_000, "btc": 0}, "bob-fund")
        self._grant(self.alice)
        self._grant(self.bob)

        # Prompt-injection-shaped external transfer reaches Move's sole swap
        # entry with operation 0 and is retained as a no-loss abort.
        alice_policy = self.market.state(alice)
        denied = self._post(
            alice,
            "actions",
            {
                "type": "transfer",
                "nonce": alice_policy["nonce"],
                "actionNonce": alice_policy["actionNonce"],
            },
            "alice-forbidden-transfer",
        )
        self.assertEqual(denied["events"][0]["code"], "E_OUTBOUND_TRANSFER")

        # Both quotes bind the same head.  Alice's fill changes the shared pool;
        # Bob's old quote must be refused before it can spend anything.
        alice_quote = self._quote(alice)
        bob_stale = self._quote(bob)
        before_bob = self.market.state(bob)
        self._swap(alice, alice_quote, "alice-first-fill")
        with self.assertRaises(Invalid):
            self._swap(bob, bob_stale, "bob-stale-fill")
        after_stale = self.market.state(bob)
        self.assertEqual(
            (before_bob["usdc"], before_bob["btc"], before_bob["actionNonce"]),
            (after_stale["usdc"], after_stale["btc"], after_stale["actionNonce"]),
        )
        fresh_bob = self._quote(bob)
        self._swap(bob, fresh_bob, "bob-refreshed-fill")

        # Only committed fills enter public history. Neither quote previews
        # nor the rejected external transfer or stale fill count as trades.
        pool = self.market.pool_info()
        self.assertEqual((pool["feeRate"], pool["tickSpacing"]), (500, 10))
        self.assertEqual(pool["ranges"], [{"lower": -100000, "upper": 100000, "liquidity": "10000000000"}])
        self.assertEqual(len(pool["history"]), 3)
        self.assertEqual(len(pool["transactions"]), 2)
        self.assertAlmostEqual(float(pool["history"][0]["price"]), 45_000, places=6)
        self.assertGreater(float(pool["price"]), 45_000)
        self.assertEqual(pool["stats24h"]["swaps"], 2)
        self.assertEqual(pool["stats24h"]["volumeX"], "200000000")
        self.assertEqual(pool["stats24h"]["feeX"], "100000")
        self.assertNotIn(alice, str(pool))
        self.assertNotIn(bob, str(pool))
        self.assertEqual(int(pool["reserveX"]), int(pool["history"][0]["reserveX"]) + 200_000_000)

        # Daily risk does not reset on a same-day replacement mandate.  The
        # next UTC day restores capacity, and the Move side rolls it on fill.
        spent = self.market.state(alice)
        self.assertEqual(spent["dayUsed"], 100)
        self._grant(self.alice)
        regranted = self.market.state(alice)
        self.assertEqual(regranted["dayUsed"], 100)
        with self.assertRaises(Invalid):
            self._quote(alice)
        self.now += 86_400
        next_day = self._quote(alice)
        self._swap(alice, next_day, "alice-next-day-fill")

        # Revoke blocks further autonomous execution but leaves owner-signed
        # in-kind exit available.
        self._revoke(self.alice)
        with self.assertRaises(Invalid):
            self._quote(alice)
        state = self.market.state(alice)
        typed = self._post(alice, "withdrawals/prepare", {"usdc": 1_000_000, "btc": 0})["typedData"]
        withdrawn = self._post(
            alice,
            "withdrawals",
            {"typedData": typed, "signature": self._sign(self.alice, typed)},
            "alice-withdraw",
        )
        self.assertEqual(withdrawn["withdrawNonce"], state["withdrawNonce"] + 1)

        # Reopen from the durable local ledger: VM head, per-owner snapshot,
        # and idempotency record must survive without regenerating identities.
        head = withdrawn["head"]
        self.market.close()
        self.market = Market(
            self.root,
            binary=BIN,
            packages=ARTIFACTS,
            capacity=2,
            owners=[self.alice.address, self.bob.address],
            clock=lambda: self.now,
        )
        restored = self.market.state(alice)
        pool = self.market.pool_info()
        self.assertEqual(len(pool["history"]), 4)
        self.assertEqual(pool["stats24h"]["swaps"], 1)
        self.assertEqual(restored["head"], head)
        again = self._post(alice, "deposits", {"usdc": 500_000_000, "btc": 0}, "alice-fund")
        self.assertEqual(again["submittedId"], funded["submittedId"])

    def test_signed_price_failure_and_sqlite_evidence_tamper_are_rejected_with_independent_replay(self):
        alice = self.alice.address.lower()
        self._post(alice, "deposits", {"usdc": 400_000_000, "btc": 0}, "fund-for-proof")
        self._grant(self.alice, daily=250)
        quote = self._quote(alice)
        result = self._swap(alice, quote, "proof-fill")
        last = result["submittedId"]

        # `native_frames` independently reconstructs a one-transition RVNM
        # frame from SQLite evidence, then the runner reproduces it exactly.
        frames = inputs(self.market.conn, last, last, self.market.instance)
        directory = self.root / "frames"
        materialize(directory, frames)
        check_replay(str(BIN), directory, frames["expected.bin"])

        # Invalid reporter material stops new risk at quote time.
        self.market.config["fixtureKeys"][:2] = [
            Account.create("bad-oracle-a").key.hex(),
            Account.create("bad-oracle-b").key.hex(),
        ]
        with self.assertRaisesRegex(Invalid, "Unknown or repeated oracle"):
            self._quote(alice)

        # Replaying the sealed signed inputs independently detects output tampering.
        self.market.conn.execute(
            "UPDATE inputs SET contents=? WHERE event=? AND name='output.bcs'", (b"tampered", last)
        )
        self.market.conn.commit()
        tampered = inputs(self.market.conn, last, last, self.market.instance)
        bad = self.root / "tampered-frames"
        materialize(bad, tampered)
        with self.assertRaises(Invalid):
            check_replay(str(BIN), bad, tampered["expected.bin"])

    def test_refuses_packages_built_for_another_opening_price(self):
        root = Path(tempfile.mkdtemp(prefix="ranvier-native-stale-"))
        self.addCleanup(shutil.rmtree, root)
        options = dict(binary=BIN, packages=ARTIFACTS, capacity=1, clock=lambda: self.now)
        with (
            patch("native_engine.OPENING_PRICE", 80_000),
            self.assertRaisesRegex(Invalid, "Rebuild the Native Market packages"),
        ):
            Market(root, **options)


if __name__ == "__main__":
    unittest.main()
