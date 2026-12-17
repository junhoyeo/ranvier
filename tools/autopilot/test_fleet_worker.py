#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Isolation/fairness tests for fleet_worker; no prover, deployment, or Engine starts."""

import json
import fcntl
import os
import threading
from pathlib import Path
import sqlite3
import tempfile
import unittest

from unittest.mock import patch
from types import SimpleNamespace
import fleet_worker as fleet


def tenant(root, owner, *, sqlite_owner=None):
    directory = root / "vaults" / owner
    directory.mkdir(parents=True)
    conn = sqlite3.connect(directory / "autopilot.sqlite")
    conn.execute("CREATE TABLE vault(singleton INTEGER PRIMARY KEY, state TEXT NOT NULL)")
    conn.execute("INSERT INTO vault VALUES(1, ?)", (json.dumps({"owner": "0x" + (sqlite_owner or owner)}),))
    conn.commit()
    conn.close()
    return directory


class FleetTest(unittest.TestCase):
    def test_shared_prover_slot_defers_work_without_marking_it_started(self):
        with tempfile.TemporaryDirectory() as raw:
            slot = Path(raw) / "machine.lock"
            started = threading.Event()
            args = SimpleNamespace(prepare_only=False, execution=False, rpc=None)
            with (
                patch.dict(os.environ, RANVIER_PROVER_LOCK=str(slot)),
                patch.object(fleet.policy, "process_job", side_effect=lambda *_: started.set()),
            ):
                with slot.open("a") as holder:
                    fcntl.flock(holder, fcntl.LOCK_EX)
                    task = threading.Thread(target=fleet.policy.process, args=(None, args), daemon=True)
                    task.start()
                    self.assertFalse(started.wait(0.15))
                task.join(timeout=3)
                self.assertTrue(started.is_set())

    def test_discovery_rejects_cross_owner_and_symlink(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            first, second = "a" * 40, "b" * 40
            tenant(root, first)
            tenant(root, second, sqlite_owner=first)
            (root / "vaults" / ("c" * 40)).symlink_to(root / "vaults" / first, target_is_directory=True)
            self.assertEqual(fleet.discover(root), [(first, root / "vaults" / first)])

    def test_round_robin_services_each_owner_once(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            first, second = "a" * 40, "b" * 40
            tenant(root, first)
            tenant(root, second)
            calls = []
            old = fleet.service
            fleet.service = lambda owner, directory, args, _root: calls.append((owner, directory)) or True
            try:
                progressed, cursor = fleet.round_robin(root, object(), 0)
            finally:
                fleet.service = old
            self.assertTrue(progressed)
            self.assertEqual([owner for owner, _ in calls], [first, second])
            self.assertEqual(cursor, 1)

    def test_busy_ledger_cannot_starve_other_wallet(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            first = tenant(root, "1" * 40)
            second = tenant(root, "2" * 40)
            args = SimpleNamespace(execution=False, prepare_only=True, rpc=None)
            with (
                fleet.tenant_lock(first),
                patch.object(fleet, "eligible", return_value=(second / "claim.json", None)),
                patch.object(fleet.policy, "process", return_value=None) as process,
            ):
                progressed, _ = fleet.round_robin(root, args)
            self.assertTrue(progressed)
            process.assert_called_once()
            self.assertEqual(process.call_args.args[1].data, second)
            self.assertEqual(process.call_args.args[0].parent, second)

    def test_predecessor_block_is_tenant_local(self):
        class Args:
            execution = False
            prepare_only = False
            rpc = None

        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            directory = tenant(root, "a" * 40)
            old = fleet.policy.ordered_jobs
            fleet.policy.ordered_jobs = lambda *_a, **_k: iter(
                [(directory / "jobs" / "x.json", {"status": "failed"})]
            )
            try:
                path, reason = fleet.eligible(directory, Args())
            finally:
                fleet.policy.ordered_jobs = old
            self.assertIsNone(path)
            self.assertIn("reconciliation", reason)


if __name__ == "__main__":
    unittest.main()
