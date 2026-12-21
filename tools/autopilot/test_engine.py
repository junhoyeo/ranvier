# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run against the actual local Move packages, using an ephemeral ethers test owner."""

import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from engine import Engine, Invalid, MAX_TARGET_BTC, ROOT
from policy import ordered_jobs, prepare

# Use the existing public fixture exclusively for synthetic no-value transactions.
TYPED = ROOT / "examples/typed-actions"
OWNER = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
SIGN = """
import { Wallet } from "ethers";
import { readFileSync } from "node:fs";
const {domain, types, message} = JSON.parse(readFileSync(0,"utf8"));
const wallet = new Wallet("0x" + "0".repeat(63) + "1");
process.stdout.write(await wallet.signTypedData(domain,{Mandate:types.Mandate},message));
"""


def signed(engine, action="Grant", amount=1000):
    data = engine.prepare(
        dict(owner=OWNER, action=action, budget=amount, cap=100, slippageBps=50, duration=24)
    )
    data["signature"] = subprocess.check_output(
        ["node", "--input-type=module", "-e", SIGN], input=json.dumps(data["typedData"]), cwd=TYPED, text=True
    )
    return data


class Integration(unittest.TestCase):
    def test_replay_from_wallet_grant_through_funding_swap_and_revocation(self):
        from audit_ledger import audit

        with tempfile.TemporaryDirectory() as folder:
            data = Path(folder)
            api = Engine(data)
            self.addCleanup(api.conn.close)
            api.post("mandates", signed(api), "audit-grant")
            for i, kind in enumerate(("limit", "swap", "transfer", "slip")):
                s = api.state()
                api.post(
                    "actions",
                    {"type": kind, "nonce": 1, "actionNonce": s["actionNonce"]},
                    f"audit-action-{i}",
                )
            api.post("mandates", signed(api, "Revoke"), "audit-revoke")
            api.post("actions", {"type": "swap", "nonce": 2, "actionNonce": 1}, "audit-revoked")
            report = audit(data)
            self.assertTrue(report["testFundingReplayed"])
            self.assertEqual(report["head"], api.state()["head"])
            self.assertEqual(len(report["records"][0]["testFunding"]), 2)
            self.assertNotIn("signature", json.dumps(report))
            self.assertEqual(
                [row["code"] for row in report["records"]],
                [
                    "OK",
                    "E_TRADE_CAP",
                    "OK",
                    "E_OUTBOUND_TRANSFER",
                    "E_SLIPPAGE",
                    "OK",
                    "E_CAPABILITY_REVOKED",
                ],
            )
            with api.conn:
                api.conn.execute("DELETE FROM events WHERE id=2")
            with self.assertRaisesRegex(Invalid, "Discontinuous"):
                audit(data)
            (seed,) = (data / "evidence").glob("*/seed-btc.bcs")
            seed.write_bytes(seed.with_name("seed-usdc.bcs").read_bytes())
            with self.assertRaisesRegex(Invalid, "evidence|replay"):
                audit(data)

    def test_scheduled_order_preferences_partial_final_target_and_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory)
            api = Engine(data)
            self.addCleanup(api.conn.close)
            api.post("mandates", signed(api, amount=150), "scheduled-grant")
            initial = api.state()
            # Preferences do not change the signed mandate nor the committed
            # head; 80 is scheduler-only and the last 70 is budget-capped.
            api.post(
                "agent", {"automatic": True, "intervalSeconds": 5, "nonce": 1, "orderUSDC": 80}, "schedule-80"
            )
            self.assertEqual(api.state()["head"], initial["head"])
            self.assertEqual(api.state()["orderUSDC"], 80)
            self.assertIsNone(api.state()["targetBtc"])
            api.conn.close()
            api = Engine(data)
            self.addCleanup(api.conn.close)
            self.assertEqual(api.state()["orderUSDC"], 80)
            self.assertEqual(api.state()["head"], initial["head"])
            for expected in (80, 150):
                with api.conn:
                    api.conn.execute("UPDATE vault SET next_run=0")
                api.tick()
                self.assertEqual(api.state()["used"], expected)
            self.assertFalse(api.state()["automatic"])
            self.assertEqual(api.state()["events"][0]["amount"], 70_000_000)
            # A target is a stop condition after a real fill, not an output cap.
            renewed = api.post("mandates", signed(api, amount=100), "scheduled-renew")
            target = renewed["btc"] + 1
            api.post(
                "agent",
                {"automatic": True, "intervalSeconds": 5, "nonce": 2, "orderUSDC": 20, "targetBtc": target},
                "schedule-target",
            )
            with api.conn:
                api.conn.execute("UPDATE vault SET next_run=0")
            api.tick()
            final = api.state()
            self.assertGreaterEqual(final["btc"], target)
            self.assertFalse(final["automatic"])
            self.assertIsNone(final["agentError"])
            self.assertEqual(final["targetBtc"], target)

    def test_scheduled_order_validation_and_target(self):
        with tempfile.TemporaryDirectory() as directory:
            api = Engine(Path(directory))
            self.addCleanup(api.conn.close)
            api.post("mandates", signed(api), "scheduled-validation-grant")
            for i, body in enumerate(
                (
                    {"automatic": True, "intervalSeconds": 5, "nonce": 1, "orderUSDC": 0},
                    {"automatic": True, "intervalSeconds": 5, "nonce": 1, "orderUSDC": 101},
                    {"automatic": True, "intervalSeconds": 5, "nonce": 1, "targetBtc": api.state()["btc"]},
                    {"automatic": True, "intervalSeconds": 5, "nonce": 1, "targetBtc": "1"},
                    {"automatic": True, "intervalSeconds": 5, "nonce": 1, "targetBtc": MAX_TARGET_BTC + 1},
                )
            ):
                with self.subTest(i=i), self.assertRaisesRegex(Invalid, "swap size|target|Target"):
                    api.post("agent", body, f"invalid-schedule-{i}")
            state = api.post(
                "agent", {"automatic": True, "intervalSeconds": 5, "nonce": 1}, "schedule-default"
            )
            self.assertEqual(state["orderUSDC"], 100)
            self.assertIsNone(state["targetBtc"])

    def test_manual_fill_reaching_target_stops_schedule_and_control_clears_preferences(self):
        with tempfile.TemporaryDirectory() as directory:
            api = Engine(Path(directory))
            self.addCleanup(api.conn.close)
            api.post("mandates", signed(api), "target-manual-grant")
            target = api.state()["btc"] + 1
            api.post(
                "agent",
                {"automatic": True, "intervalSeconds": 5, "nonce": 1, "orderUSDC": 20, "targetBtc": target},
                "target-manual-on",
            )
            api.post("actions", {"type": "swap", "nonce": 1, "actionNonce": 0}, "target-manual-fill")
            state = api.state()
            self.assertFalse(state["automatic"])
            self.assertEqual(state["targetBtc"], target)
            self.assertIsNone(state["agentError"])
            revoked = api.post("mandates", signed(api, "Revoke"), "target-manual-revoke")
            self.assertEqual(revoked["orderUSDC"], revoked["cap"])
            self.assertIsNone(revoked["targetBtc"])

    def test_quote_is_disposable_and_commits_only_the_reviewed_fill(self):
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory)
            api = Engine(data)
            self.addCleanup(api.conn.close)
            api.post("mandates", signed(api), "quote-grant")
            head = api.state()
            order = dict(type="swap", amount=37, head=head["head"], nonce=1, actionNonce=0)
            snapshot = set((data / "evidence").iterdir())
            quote = api.post("quotes", order, None)
            self.assertEqual(api.state(), head)
            self.assertEqual(quote["minOutput"], 46019)
            self.assertEqual(quote["budgetLeft"], 963)
            self.assertGreaterEqual(quote["output"], quote["minOutput"])
            confirm = dict(order, quoteExpiresAt=quote["expiresAt"], expectedOutput=quote["output"])
            for k, val in (
                ("head", "0x" + "00" * 32),
                ("quoteExpiresAt", 1),
                ("expectedOutput", quote["output"] + 1),
                ("amount", 101),
            ):
                with self.assertRaises(Invalid):
                    api.post("actions", {**confirm, k: val}, "changed-" + k)
            self.assertEqual(set((data / "evidence").iterdir()), snapshot)
            self.assertFalse(list((data / "jobs").glob("*.json")))
            self.assertEqual(api.state(), head)
            filled = api.post("actions", confirm, "confirm-swap")
            self.assertEqual(filled["btc"] - head["btc"], quote["output"])
            self.assertEqual(filled["used"], 37)
            self.assertEqual(len(list((data / "jobs").glob("*.json"))), 1)
            with self.assertRaises(Invalid):
                api.post("actions", confirm, "replayed-quote")

    def test_full_proof_queue_pauses_trading_but_allows_revoke(self):
        from fleet import VaultFleet

        with tempfile.TemporaryDirectory() as directory:
            fleet = VaultFleet(directory)
            try:
                api = fleet.engine_for(OWNER)
                self.assertEqual(api.state()["proofQueue"]["limit"], 8)
                api.proof_queue_limit = 1
                api.post("mandates", signed(api), "fleet-grant")
                schedule = {"automatic": True, "intervalSeconds": 5, "nonce": 1}
                api.post("agent", schedule, "fleet-enable")
                trade = {"type": "swap", "nonce": 1, "actionNonce": 0}
                fill = api.post("actions", trade, "fleet-fill")
                self.assertTrue(fill["proofQueue"]["saturated"])
                self.assertEqual(api.post("actions", trade, "fleet-fill")["used"], 100)
                with api.conn:
                    api.conn.execute("UPDATE vault SET next_run=0")
                api.tick()
                self.assertFalse(api.state()["automatic"])
                self.assertIn("paused", api.state()["agentError"])
                for route, payload in [("quotes", trade), ("actions", trade), ("agent", schedule)]:
                    with self.assertRaisesRegex(Invalid, "Proof queue is full"):
                        api.post(route, payload, "fleet-limit-" + route)
                revoked = api.post("mandates", signed(api, "Revoke"), "fleet-revoke")
                self.assertFalse(revoked["enabled"])
                self.assertEqual(api.receipt(2)["after"]["used"], 100)
                self.assertEqual(len(revoked["events"]), 3)
            finally:
                fleet.close()

    def test_signed_lifecycle(self):
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory)
            api = Engine(data)
            first = api.state()
            grant = signed(api)
            forged = copy.deepcopy(grant)
            forged["typedData"]["message"]["perTradeUSDC"] += 1
            with self.assertRaises(Invalid):
                api.post("mandates", forged, "modified-grant")
            self.assertEqual(api.state(), first)
            self.assertFalse(any((data / "jobs").glob("*")))
            activated = api.post("mandates", grant, "signed-grant")
            self.assertEqual((activated["usdc"], activated["btc"]), (20_000_000_000, 6_000_000))
            with self.assertRaises(Invalid):
                api.post("mandates", grant, "replayed-grant")

            trade = {"type": "swap", "nonce": 1, "actionNonce": 0}
            # Halt after commit but before outbox delivery and retry with the same key.
            with patch.object(api, "flush", side_effect=OSError("interrupted")):
                with self.assertRaises(OSError):
                    api.post("actions", trade, "one-trade")
            api.conn.close()
            api = Engine(data)
            committed = api.post("actions", trade, "one-trade")
            self.assertEqual(len(committed["events"]), 2)
            self.assertEqual(committed["used"], 100)
            self.assertGreaterEqual(committed["btc"], 6_124_375)
            self.assertEqual(committed["usdc"], 19_900_000_000)
            with self.assertRaises(Invalid):
                api.post("actions", trade, "stale-order")
            with self.assertRaises(Invalid):
                api.post("actions", dict(trade, actionNonce=1), "one-trade")
            jobs = list((data / "jobs").glob("*.json"))
            self.assertEqual(len(jobs), 1)
            job = json.loads(jobs[0].read_text())
            self.assertEqual(len(prepare(data, job)), 152)
            execution_path, execution = next(ordered_jobs(data, execution=True))
            statement = prepare(data, execution, execution=True)
            self.assertEqual((len(statement), statement[:5]), (282, b"RVAE\x01"))
            self.assertEqual(statement[78:110].hex(), job["txHash"][2:])
            self.assertEqual(int.from_bytes(statement[274:], "big"), 100_000_000)
            self.assertEqual(execution["kind"], "execution")
            # Check receipt-to-statement binding separately from seal verification.
            from verify import KEYS, statement as parse_statement

            exported = api.receipt(2)
            bundle = exported["proofs"]["execution"]
            key = KEYS["execution"]
            bundle.update(
                status="proven",
                programKey=key,
                publicValues="0x" + statement.hex(),
                proofBytes="0x" + "00" * 356,
            )
            self.assertEqual(parse_statement(exported, "execution", key)[0], statement)
            for side, attr in [("before", "slippageBps"), ("after", "actionNonce"), ("before", "used")]:
                altered = copy.deepcopy(exported)
                altered[side][attr] += 1
                with self.assertRaisesRegex(ValueError, "Wrong execution"):
                    parse_statement(altered, "execution", key)
            self.assertEqual(api.receipt(2)["proof"]["kind"], "execution")
            self.assertEqual(api.receipt(2)["proofs"]["policy"]["status"], "queued")
            execution["event"]["txHash"] = "0x" + "00" * 32
            execution_path.write_text(json.dumps(execution))
            with self.assertRaises(Invalid):
                api.receipt(2)
            with self.assertRaisesRegex(ValueError, "Changed queued transaction"):
                list(ordered_jobs(data, execution=True))
            execution_path.unlink()
            changed = copy.deepcopy(job)
            changed["event"]["after"]["btc"] += 1
            with self.assertRaisesRegex(ValueError, "Replay state mismatch"):
                prepare(data, changed)
            for kind, expected in (
                ("limit", "E_TRADE_CAP"),
                ("transfer", "E_OUTBOUND_TRANSFER"),
                ("slip", "E_SLIPPAGE"),
            ):
                resp = api.post("actions", dict(trade, type=kind, actionNonce=1), "test-" + kind + "-action")
                self.assertEqual(resp["events"][0]["code"], expected)
                for field in ("usdc", "btc", "used", "actionNonce"):
                    self.assertEqual(resp[field], committed[field])
            schedule = {"automatic": True, "intervalSeconds": 5, "nonce": 1}
            api.post("agent", schedule, "schedule-on")
            api.conn.close()
            api = Engine(data)
            with api.conn:
                api.conn.execute("UPDATE vault SET next_run=0")
            api.tick()
            self.assertTrue(api.state()["events"][0]["automatic"])
            self.assertEqual(api.state()["used"], 200)
            revoked = api.post("mandates", signed(api, "Revoke"), "control-revoke")
            self.assertFalse(revoked["automatic"])
            denied = api.post("actions", dict(trade, nonce=2, actionNonce=2), "try-after-revoke")
            self.assertEqual(denied["events"][0]["code"], "E_CAPABILITY_REVOKED")
            renewed = api.post("mandates", signed(api, amount=150), "control-renew")
            self.assertEqual(renewed["usdc"], 19_800_000_000)
            self.assertEqual(renewed["actionNonce"], 0)
            for i in range(3):
                current = api.post("actions", dict(trade, nonce=3, actionNonce=i), f"last-swap-{i}")
            self.assertEqual(current["used"], 150)
            self.assertEqual(current["events"][0]["code"], "E_BUDGET_EXHAUSTED")
            self.assertEqual(len(list((data / "jobs").glob("*.json"))), 4)
            work = list(ordered_jobs(data))
            work[0][0].touch()
            self.assertEqual(
                [row["event"]["amount"] for _, row in ordered_jobs(data)], [100_000_000] * 3 + [50_000_000]
            )
            stale = work[0][1]
            stale["event"]["amount"] += 1
            work[0][0].write_text(json.dumps(stale))
            with self.assertRaisesRegex(ValueError, "Changed queued transaction"):
                list(ordered_jobs(data))
            api.conn.close()


if __name__ == "__main__":
    unittest.main()
