#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Deterministic service tests using a small VM executable substitute."""

import os
import tempfile
import unittest
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_typed_data

from engine import Invalid
from lending_service import LendingService


FAKE = r"""#!/usr/bin/env python3
import hashlib,json,sys
from pathlib import Path
d=Path(sys.argv[1]); q=json.loads(sys.stdin.read()); p=d/'s.json'; s=json.loads(p.read_text()) if p.exists() else {'created':False,'active':False,'expiresAt':0,'cap':0,'supplied':0,'ownerBalance':1000,'available':0,'receipts':0,'feeBalance':0,'feeSpent':0,'feePerAction':3,'version':0}
op=q['op']; now=q['timestamp']
if op=='create': s.update(created=True,active=True,cap=q['cap'],expiresAt=q['expiresAt'])
elif op=='fund': s['ownerBalance']-=q['amount'];s['available']+=q['amount'];s['feeBalance']+=q['feeBuffer']
elif op=='supply': s['available']-=q['amount'];s['receipts']+=q['amount'];s['supplied']+=q['amount'];s['feeBalance']-=3
elif op in ('withdraw','emergency'): s['receipts']-=q['amount'];s['available']+=q['amount'];s['feeBalance']+=q['feeBuffer']-3
elif op=='redeem': s['available']-=q['amount'];s['ownerBalance']+=q['amount']
elif op=='revoke': s['active']=False
if op in ('supply','withdraw','emergency'): s['feeSpent'] += 3
if op!='state': s['version']+=1
if min(s['ownerBalance'],s['available'],s['receipts'],s['feeBalance'])<0 or s['supplied']>s['cap']: print(json.dumps({'error':'native rejection'}));sys.exit()
p.write_text(json.dumps(s)); base='0x'+hashlib.sha256(q['evmOwner'].encode()).hexdigest(); out=dict(s,owner=base,agent='0x'+'11'*32,vault='0x'+'22'*32,asset='0x'+'33'*32,symbol='tUSDC',decimals=6,head='0x'+hashlib.sha256(p.read_bytes()).hexdigest(),txHash=None if op=='state' else '0x'+hashlib.sha256((op+str(s['version'])).encode()).hexdigest());print(json.dumps(out))
"""

FAKE_GENESIS = FAKE.replace("'version':0", "'version':7")


class LendingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.binary = root / "fake.py"
        self.binary.write_text(FAKE)
        self.binary.chmod(0o700)
        self.packages = root / "packages"
        self.packages.mkdir()
        self.now = 1000
        self.service = LendingService(
            root / "data",
            self.binary,
            self.packages,
            "https://app.test",
            clock=lambda: self.now,
        )
        self.owner = Account.create().address.lower()

    def tearDown(self):
        self.service.close()
        self.tmp.cleanup()

    def signed(self, payload):
        typed = self.service.prepare(self.owner, payload)["typedData"]
        # Account is held only by this test, never submitted to the service.
        sig = Account.sign_message(
            encode_typed_data(full_message=typed), self.key.key
        ).signature.hex()
        return {"typedData": typed, "signature": "0x" + sig}

    def execute(self, payload, key):
        return self.service.execute(self.owner, self.signed(payload), key)

    def test_isolated_durable_signed_workflow(self):
        self.key = Account.from_key(Account.create().key)
        self.owner = self.key.address.lower()
        self.execute(
            {
                "op": "create",
                "amount": "0",
                "feeBuffer": "0",
                "cap": "400",
                "duration": 2,
            },
            "create",
        )
        self.execute(
            {
                "op": "fund",
                "amount": "500",
                "feeBuffer": "9",
                "cap": "0",
                "duration": 0,
            },
            "fund",
        )
        self.execute(
            {
                "op": "supply",
                "amount": "400",
                "feeBuffer": "0",
                "cap": "0",
                "duration": 0,
            },
            "supply",
        )
        withdrawal = self.signed(
            {
                "op": "withdraw",
                "amount": "250",
                "feeBuffer": "0",
                "cap": "0",
                "duration": 0,
            }
        )
        state = self.service.execute(self.owner, withdrawal, "withdraw")
        self.assertEqual(
            (state["available"], state["receipts"], state["feeBalance"]),
            ("350", "150", "3"),
        )
        with self.assertRaisesRegex(Invalid, "Move rejected"):
            self.execute(
                {
                    "op": "supply",
                    "amount": "1",
                    "feeBuffer": "0",
                    "cap": "0",
                    "duration": 0,
                },
                "over",
            )
        again = self.service.execute(self.owner, withdrawal, "withdraw")
        self.assertEqual(again, state)
        with self.assertRaises(Invalid):
            self.service.execute(self.owner, withdrawal, "different-key")
        with self.assertRaises(Invalid):
            self.service.receipt(
                Account.create().address.lower(), state["events"][0]["id"]
            )
        self.assertEqual(self.service.state(self.owner), state)
        self.service.close()
        self.service = LendingService(
            Path(self.tmp.name) / "data",
            self.binary,
            self.packages,
            "https://app.test",
            clock=lambda: self.now,
        )
        self.assertEqual(self.service.state(self.owner)["receipts"], "150")

    def test_wrong_signer_and_stale_signature_rejected(self):
        self.key = Account.create()
        other = Account.create()
        self.owner = self.key.address.lower()
        typed = self.service.prepare(
            self.owner,
            {
                "op": "create",
                "amount": "0",
                "feeBuffer": "0",
                "cap": "2",
                "duration": 1,
            },
        )["typedData"]
        bad = {
            "typedData": typed,
            "signature": "0x"
            + Account.sign_message(
                encode_typed_data(full_message=typed), other.key
            ).signature.hex(),
        }
        with self.assertRaisesRegex(Invalid, "does not belong"):
            self.service.execute(self.owner, bad, "bad")

    def test_short_signing_delay_keeps_reviewed_deadline(self):
        self.key = Account.create()
        self.owner = self.key.address.lower()
        signed = self.signed(
            {"op": "create", "amount": "0", "feeBuffer": "0", "cap": "2", "duration": 1}
        )
        self.now += 2
        self.assertTrue(self.service.execute(self.owner, signed, "delayed")["created"])

    def test_owner_recovers_after_revoke_and_expiry_with_event_snapshots(self):
        self.key = Account.create()
        self.owner = self.key.address.lower()
        self.execute(
            {
                "op": "create",
                "amount": "0",
                "feeBuffer": "0",
                "cap": "400",
                "duration": 1,
            },
            "create",
        )
        self.execute(
            {
                "op": "fund",
                "amount": "500",
                "feeBuffer": "6",
                "cap": "0",
                "duration": 0,
            },
            "fund",
        )
        self.execute(
            {
                "op": "supply",
                "amount": "400",
                "feeBuffer": "0",
                "cap": "0",
                "duration": 0,
            },
            "supply",
        )
        self.execute(
            {
                "op": "revoke",
                "amount": "0",
                "feeBuffer": "0",
                "cap": "0",
                "duration": 0,
            },
            "revoke",
        )
        self.now += 3601
        emergency = self.execute(
            {
                "op": "emergency",
                "amount": "400",
                "feeBuffer": "0",
                "cap": "0",
                "duration": 0,
            },
            "emergency",
        )
        event = emergency["events"][0]
        self.assertEqual(
            (
                event["before"]["receipts"],
                event["after"]["available"],
                event["feeCharged"],
            ),
            ("400", "500", "3"),
        )
        redeemed = self.execute(
            {
                "op": "redeem",
                "amount": "500",
                "feeBuffer": "0",
                "cap": "0",
                "duration": 0,
            },
            "redeem",
        )
        self.assertEqual(redeemed["ownerBalance"], "1000")

    def test_insufficient_fee_is_not_a_success(self):
        self.key = Account.create()
        self.owner = self.key.address.lower()
        self.execute(
            {
                "op": "create",
                "amount": "0",
                "feeBuffer": "0",
                "cap": "1",
                "duration": 1,
            },
            "create",
        )
        self.execute(
            {"op": "fund", "amount": "1", "feeBuffer": "0", "cap": "0", "duration": 0},
            "fund",
        )
        with self.assertRaisesRegex(Invalid, "Move rejected"):
            self.execute(
                {
                    "op": "supply",
                    "amount": "1",
                    "feeBuffer": "0",
                    "cap": "0",
                    "duration": 0,
                },
                "no-fee",
            )

    def test_fee_discrepancy_cannot_advance_ledger(self):
        self.key = Account.create()
        self.owner = self.key.address.lower()
        self.execute({"op": "create", "cap": "20", "duration": 1}, "create")
        before = self.execute({"op": "fund", "amount": "20", "feeBuffer": "9"}, "fund")
        self.binary.write_text(FAKE.replace("s['feeSpent'] += 3", "s['feeSpent'] += 4"))
        with self.assertRaisesRegex(Invalid, "fee differs"):
            self.execute({"op": "supply", "amount": "10"}, "supply")
        self.assertEqual(self.service.state(self.owner), before)

    def test_instance_is_persisted_per_deployment_not_derived_from_owner(self):
        self.key = Account.create()
        self.owner = self.key.address.lower()
        first = self.service.prepare(
            self.owner,
            {
                "op": "create",
                "amount": "0",
                "feeBuffer": "0",
                "cap": "1",
                "duration": 1,
            },
        )["typedData"]["domain"]["salt"]
        self.service.close()
        self.service = LendingService(
            Path(self.tmp.name) / "data",
            self.binary,
            self.packages,
            "https://app.test",
            clock=lambda: self.now,
        )
        self.assertEqual(
            self.service.prepare(
                self.owner,
                {
                    "op": "create",
                    "amount": "0",
                    "feeBuffer": "0",
                    "cap": "1",
                    "duration": 1,
                },
            )["typedData"]["domain"]["salt"],
            first,
        )
        other = LendingService(
            Path(self.tmp.name) / "other",
            self.binary,
            self.packages,
            "https://app.test",
            clock=lambda: self.now,
        )
        self.addCleanup(other.close)
        self.assertNotEqual(
            other.prepare(
                self.owner,
                {
                    "op": "create",
                    "amount": "0",
                    "feeBuffer": "0",
                    "cap": "1",
                    "duration": 1,
                },
            )["typedData"]["domain"]["salt"],
            first,
        )

    def test_initial_snapshot_pins_nonzero_vm_genesis_head_and_version(self):
        self.key = Account.create()
        self.owner = self.key.address.lower()
        self.binary.write_text(FAKE_GENESIS)
        prepared = self.service.prepare(
            self.owner,
            {
                "op": "create",
                "amount": "0",
                "feeBuffer": "0",
                "cap": "1",
                "duration": 1,
            },
        )["typedData"]["message"]
        self.assertEqual(prepared["version"], 7)
        self.assertNotEqual(prepared["head"], "0x" + "00" * 32)

    @unittest.skipUnless(
        os.environ.get("RUN_REAL_LENDING") == "1", "set RUN_REAL_LENDING=1"
    )
    def test_real_vm_signed_supply_and_withdraw_lifecycle(self):
        def usdc(amount):
            return str(amount * 10**6)

        root = Path(__file__).resolve().parents[2]
        binary = root / "crates/ranvier-aptos-executor/target/debug/examples/lending"
        packages = root / "target/native-lending-packages"
        self.service.close()
        real = LendingService(
            Path(self.tmp.name) / "real", binary, packages, "https://app.test"
        )
        self.addCleanup(real.close)
        real.prewarm()
        account = Account.create()
        owner = account.address.lower()

        def act(payload, key):
            typed = real.prepare(owner, payload)["typedData"]
            signature = (
                "0x"
                + Account.sign_message(
                    encode_typed_data(full_message=typed), account.key
                ).signature.hex()
            )
            return real.execute(
                owner, {"typedData": typed, "signature": signature}, key
            )

        act(
            {
                "op": "create",
                "amount": "0",
                "feeBuffer": "0",
                "cap": usdc(400),
                "duration": 1,
            },
            "create",
        )
        act(
            {
                "op": "fund",
                "amount": usdc(500),
                "feeBuffer": "300000",
                "cap": "0",
                "duration": 0,
            },
            "fund",
        )
        act(
            {
                "op": "supply",
                "amount": usdc(400),
                "feeBuffer": "0",
                "cap": "0",
                "duration": 0,
            },
            "supply",
        )
        state = act(
            {
                "op": "withdraw",
                "amount": usdc(250),
                "feeBuffer": "0",
                "cap": "0",
                "duration": 0,
            },
            "withdraw",
        )
        self.assertEqual(
            (state["available"], state["receipts"], state["feeBalance"]),
            (usdc(350), usdc(150), "100000"),
        )
        self.assertEqual(state["cap"], state["supplied"])
        self.assertEqual(
            (state["symbol"], state["decimals"], state["ownerBalance"]),
            ("tUSDC", 6, usdc(500)),
        )
        with self.assertRaises(Invalid):
            act({"op": "supply", "amount": "1"}, "over-cap")
        self.assertEqual(real.state(owner), state)
        other = real.state(Account.create().address.lower())
        for name in ("owner", "agent", "vault"):
            self.assertNotEqual(other[name], state[name])
        self.assertEqual(other["events"], [])
        real.close()
        real = LendingService(
            Path(self.tmp.name) / "real", binary, packages, "https://app.test"
        )
        self.addCleanup(real.close)
        self.assertEqual(real.state(owner), state)
        act({"op": "revoke"}, "revoke")
        with self.assertRaises(Invalid):
            act({"op": "withdraw", "amount": "1"}, "revoked")
        act({"op": "emergency", "amount": usdc(150)}, "emergency")
        final = act({"op": "redeem", "amount": usdc(500)}, "redeem")
        self.assertEqual(
            (final["ownerBalance"], final["available"], final["feeSpent"]),
            (usdc(1000), "0", "300000"),
        )
        self.assertEqual(len(final["events"]), 7)
        self.assertEqual(
            real.receipt(owner, state["events"][0]["id"]), state["events"][0]
        )


if __name__ == "__main__":
    unittest.main()
