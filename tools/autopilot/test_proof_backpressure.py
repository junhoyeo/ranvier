# SPDX-License-Identifier: AGPL-3.0-or-later
"""Durable per-vault proof-queue backpressure checks; no native VM/prover."""

import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from engine import Engine, Invalid, PROOF_QUEUE_LIMIT


class BackpressureTest(unittest.TestCase):
    def engine(self, directory):
        engine = Engine.__new__(Engine)
        engine.data = Path(directory)
        engine.reserve = None
        engine.proof_queue_limit = PROOF_QUEUE_LIMIT
        engine.lock = threading.RLock()
        engine.conn = sqlite3.connect(":memory:")
        engine.conn.execute(
            "CREATE TABLE events(id INTEGER PRIMARY KEY, job_id TEXT, proof_job TEXT, payload TEXT)"
        )
        return engine

    def enqueue(self, engine, number, status="queued", complete=False):
        tag = f"{number:064x}"
        event = {}
        engine.conn.execute(
            "INSERT INTO events(job_id,proof_job,payload) VALUES(?,?,?)", (tag, "{}", json.dumps(event))
        )
        job = {"id": tag, "kind": "policy", "event": event, "status": status}
        if complete:
            job.update(publicValues="0x01", programKey="0x02", proofBytes="0x03")
        path = engine.data / "jobs" / f"{tag}.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(job))

    def test_missing_and_malformed_worker_documents_remain_backlogged(self):
        with tempfile.TemporaryDirectory() as raw:
            engine = self.engine(raw)
            self.addCleanup(engine.conn.close)
            for index in range(PROOF_QUEUE_LIMIT - 1):
                self.enqueue(engine, index)
            (engine.data / "jobs" / ("0" * 64 + ".json")).write_text("{")
            missing = f"{PROOF_QUEUE_LIMIT:064x}"
            engine.conn.execute(
                "INSERT INTO events(job_id,proof_job,payload) VALUES(?,?,?)", (missing, "{}", json.dumps({}))
            )
            backlog = engine._proof_queue()
            self.assertEqual(backlog["unfinished"], PROOF_QUEUE_LIMIT)
            self.assertTrue(backlog["saturated"])
            with self.assertRaisesRegex(Invalid, "Proof queue is full"):
                engine._require_proof_capacity()

    def test_verified_complete_document_releases_one_slot(self):
        with tempfile.TemporaryDirectory() as raw:
            engine = self.engine(raw)
            self.addCleanup(engine.conn.close)
            for index in range(PROOF_QUEUE_LIMIT):
                self.enqueue(engine, index, status="proven", complete=index == 0)
            backlog = engine._proof_queue()
            self.assertEqual(backlog["unfinished"], PROOF_QUEUE_LIMIT - 1)
            self.assertFalse(backlog["saturated"])
            self.assertEqual(engine._require_proof_capacity()["limit"], PROOF_QUEUE_LIMIT)

    def test_standalone_engine_default_has_no_cap(self):
        with tempfile.TemporaryDirectory() as raw:
            engine = self.engine(raw)
            self.addCleanup(engine.conn.close)
            engine.proof_queue_limit = None
            for index in range(PROOF_QUEUE_LIMIT + 2):
                self.enqueue(engine, index)
            self.assertEqual(engine._proof_queue(), {"limit": None, "unfinished": 0, "saturated": False})
            engine._require_proof_capacity()

    def test_execution_job_is_preferred_and_mismatch_does_not_release_slot(self):
        with tempfile.TemporaryDirectory() as raw:
            engine = self.engine(raw)
            self.addCleanup(engine.conn.close)
            tag = f"{1:064x}"
            event = {"ok": True, "type": "swap"}
            engine.conn.execute(
                "INSERT INTO events(job_id,proof_job,payload) VALUES(?,?,?)", (tag, "{}", json.dumps(event))
            )
            policy = engine.data / "jobs" / f"{tag}.json"
            policy.parent.mkdir()
            policy.write_text(
                json.dumps(
                    {
                        "id": tag,
                        "kind": "policy",
                        "event": event,
                        "status": "proven",
                        "publicValues": "0x1",
                        "programKey": "0x2",
                        "proofBytes": "0x3",
                    }
                )
            )
            execution = engine.data / "execution-jobs" / f"{tag}.json"
            execution.parent.mkdir()
            execution.write_text(
                json.dumps(
                    {
                        "id": tag,
                        "kind": "execution",
                        "event": {"ok": False},
                        "status": "proven",
                        "publicValues": "0x1",
                        "programKey": "0x2",
                        "proofBytes": "0x3",
                    }
                )
            )
            self.assertEqual(engine._proof_queue()["unfinished"], 1)

    def test_automatic_pause_records_an_explainable_persisted_reason(self):
        with tempfile.TemporaryDirectory() as raw:
            engine = self.engine(raw)
            self.addCleanup(engine.conn.close)
            engine.conn.execute("CREATE TABLE vault(automatic INTEGER,next_run INTEGER,last_error TEXT)")
            engine.conn.execute("INSERT INTO vault VALUES(1,123,NULL)")
            engine._pause_for_proof_backpressure()
            state = engine.conn.execute("SELECT automatic,next_run,last_error FROM vault").fetchone()
            self.assertEqual(state[:2], (0, 0))
            self.assertIn(str(PROOF_QUEUE_LIMIT), state[2])


if __name__ == "__main__":
    unittest.main()
