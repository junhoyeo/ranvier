#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Use the archived proof and private export, without writing to a chain."""

import importlib.util
import json
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

if importlib.util.find_spec("eth_abi") is None:
    raise unittest.SkipTest("Use uv run --offline tools/autopilot/test_finalize_jobs.py")

import finalize_jobs as finalizer
from engine import Engine, Invalid
from native_queue import publish_fleet
from proof_worker import atomic_json
from verify_archive import EVIDENCE, VERIFIER, expand, RUNTIME

TAG = "a" * 64
FIXTURE = EVIDENCE / "private-finality"


class PrivateTrade(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.trade = json.loads((FIXTURE / "verified-swap.json").read_text())
        self.history = json.loads((EVIDENCE / "private-policy.json").read_text())
        self.board = self.root / "board"
        self.registry = self.history["runs"][1]
        self.market = self.history["settlement"]
        atomic_json(self.board / "board.json", {"contractAddress": self.registry["registry"]})
        self.job = {**self.trade, "id": TAG, "status": "proven", "kind": "policy", "artifacts": "local-only"}
        self.checkpoint = self.root / "grandpa"
        self.checkpoint.mkdir()
        (self.checkpoint / "export.bin").write_bytes((FIXTURE / "export.bin").read_bytes())
        self.meta = {
            "genesis": self.history["genesis"],
            "finalized_head": self.history["finality"]["checkpoint"],
            "finalized_number": 512,
        }
        atomic_json(self.checkpoint / "capture.json", self.meta)
        self.ledger = self.tenant(self.trade["event"]["before"]["owner"])

    def tenant(self, owner):
        data = self.root / "vaults" / owner[2:]
        data.mkdir(parents=True)
        with sqlite3.connect(data / "autopilot.sqlite") as db:
            db.execute("CREATE TABLE vault(singleton INTEGER PRIMARY KEY, state TEXT)")
            db.execute(
                "INSERT INTO vault VALUES(1,?)", (json.dumps({**self.job["event"]["after"], "owner": owner}),)
            )
            db.execute("CREATE TABLE events(id INTEGER PRIMARY KEY,job_id TEXT,proof_job TEXT)")
            db.execute("INSERT INTO events VALUES(1,?,?)", (TAG, json.dumps(self.job)))
        db.close()
        atomic_json(data / "jobs" / (TAG + ".json"), self.job)
        atomic_json(
            data / "evidence" / TAG / "proof-input.json",
            {"id": TAG, "profile": {"kind": finalizer.PROFILE}, "artifacts": self.trade["artifacts"]},
        )
        return data

    def add_events(self):
        for step, name, item in (
            ("registry", "native-records", self.registry),
            ("market", "native-market", self.market),
        ):
            folder = self.ledger / name / "policy"
            target = folder / (TAG + ".json")
            bundle = json.loads((FIXTURE / (step + ".json")).read_text())
            atomic_json(target, bundle["mined"])
            atomic_json(target.with_suffix(".submitted.json"), bundle["submission"])
            atomic_json(target.with_suffix(".included.json" if step == "registry" else ".settled.json"), item)
            cached = self.ledger / "native-market" / "policy" / ".finality" / TAG
            atomic_json(cached / (step + "-capture.json"), expand(bundle, RUNTIME.read_bytes()))

    def test_height_and_export_must_agree(self):
        self.assertEqual(len(finalizer.checkpoint_ok(self.checkpoint)), 512)
        atomic_json(self.checkpoint / "capture.json", {**self.meta, "finalized_number": 1024})
        with self.assertRaisesRegex(ValueError, "checkpoint identity"):
            finalizer.checkpoint_ok(self.checkpoint)

    def test_wait_for_justification_without_scanning_history(self):
        chain = Mock()
        chain.node.rpc.side_effect = ["0x123", {"number": "0x3ff"}]
        with patch.object(finalizer.native_chain.live, "capture") as capture:
            self.assertIsNone(finalizer.capture_checkpoint(chain, self.root / "cache", 618))
            capture.assert_not_called()

    def test_other_wallet_cannot_publish_this_job_or_block_its_owner(self):
        self.tenant("0x" + "1" * 40)
        with (
            patch("native_queue.prepare", return_value=bytes.fromhex(self.trade["publicValues"][2:])),
            patch("native_receipts.record") as record,
            self.assertLogs(level="WARNING"),
        ):

            def accept(*args):
                atomic_json(args[-1].with_suffix(".included.json"), self.registry)

            record.side_effect = accept
            self.assertEqual(publish_fleet(self.root, self.board, self.root, False), 1)
            self.assertEqual(record.call_count, 1)
            self.assertTrue(record.call_args.args[-1].is_relative_to(self.ledger))
            self.assertEqual(publish_fleet(self.root, self.board, self.root, False), 1)
            self.assertEqual(record.call_count, 1)

    def test_unknown_send_never_rebroadcasts(self):
        record = self.ledger / "native-records" / "policy" / (TAG + ".submitted.json")
        atomic_json(record, {"transaction": "0x" + "0" * 64})
        with (
            patch("native_queue.prepare", return_value=bytes.fromhex(self.trade["publicValues"][2:])),
            patch("native_receipts.record") as send,
            self.assertLogs(level="WARNING"),
        ):
            for _ in range(2):
                self.assertEqual(publish_fleet(self.root, self.board, self.root, False), 1)
            send.assert_not_called()
        marker = json.loads(record.with_name(TAG + ".delivery.json").read_text())
        self.assertEqual(marker["status"], "needs-review")

    @unittest.skipUnless(
        VERIFIER.is_file() and finalizer.finality.BOARD.is_file(), "build the Frontier verifier and contracts"
    )
    def test_exact_events_restart_and_conflicting_market(self):
        self.add_events()
        target = finalizer.final_path(self.ledger, "policy", TAG)
        args = SimpleNamespace(
            data=self.root,
            chain=self.root,
            deployment=self.board,
            kind="policy",
            fleet=True,
            verifier=VERIFIER,
            checkpoint=self.checkpoint,
        )
        # Only live RPC identity checks are replaced. The two signed calls,
        # trie witnesses, GRANDPA justification and exact logs are real.
        with (
            patch.object(finalizer, "Chain"),
            patch.object(
                finalizer, "checked_board", return_value=(None, self.registry["registry"], None, None)
            ),
            patch.object(finalizer, "checked_market", return_value=(self.market["market"], None)),
            patch.object(
                finalizer.finality, "capture", side_effect=AssertionError("unexpected network access")
            ),
        ):
            finalizer.service_data(self.ledger, args)
            result = json.loads(target.read_text())
            self.assertEqual(result["checkpoint"], self.meta["finalized_head"])
            self.assertEqual(result["number"], 512)
            stamp = target.stat().st_mtime_ns
            finalizer.service_data(self.ledger, args)
            self.assertEqual(target.stat().st_mtime_ns, stamp)
            with self.assertRaisesRegex(ValueError, "conflicts with job"):
                atomic_json(target, {**result, "marketTxHash": "0x" + "1" * 64})
                finalizer.service_data(self.ledger, args)
            engine = Engine.__new__(Engine)
            engine.data = self.ledger
            with self.assertRaisesRegex(Invalid, "checkpoint"):
                engine._event((1, TAG, json.dumps(self.trade["event"])))


if __name__ == "__main__":
    unittest.main()
