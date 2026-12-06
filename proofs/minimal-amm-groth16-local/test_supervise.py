# SPDX-License-Identifier: AGPL-3.0-or-later
import importlib.util
import os
import subprocess
import sys
import hashlib
import tempfile
import unittest
from unittest.mock import patch, call
from pathlib import Path

spec = importlib.util.spec_from_file_location("supervisor", Path(__file__).with_name("supervise.py"))
supervisor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(supervisor)


class SupervisorEnvironmentTest(unittest.TestCase):
    def test_proof_environment(self):
        env = supervisor.proof_env(Path("/private/attempt"))
        self.assertEqual(env["HOME"], os.environ["HOME"])
        self.assertEqual(env["TMPDIR"], "/private/attempt/tmp")
        for key in ("CORE", "SPLICING", "PREPARE_REDUCE", "RECURSION_EXECUTOR", "RECURSION_PROVER", "SETUP", "DEFERRED"):
            self.assertEqual(env["SP1_WORKER_NUM_" + key + "_WORKERS"], "1")
            self.assertEqual(env["SP1_WORKER_" + key + "_BUFFER_SIZE"], "1")
        for key in ("SP1_WORKER_NUMBER_OF_GAS_EXECUTORS", "SP1_WORKER_GAS_EXECUTOR_BUFFER_SIZE", "SP1_WORKER_NUMBER_OF_SEND_SPLICE_WORKERS_PER_SPLICE", "SP1_WORKER_SEND_SPLICE_INPUT_BUFFER_SIZE_PER_SPLICE"):
            self.assertEqual(env[key], "1")
        self.assertEqual(env["SP1_WORKER_GLOBAL_MEMORY_BUFFER_SIZE"], "2")
        self.assertEqual((env["RAYON_NUM_THREADS"], env["TOKIO_WORKER_THREADS"], env["GOMAXPROCS"]), ("4", "4", "4"))
        self.assertEqual((env["GOPROXY"], env["GOSUMDB"]), ("off", "off"))
        self.assertNotIn("SP1_WORKER_MAX_REDUCE_ARITY", env)
        self.assertNotIn("SP1_WORKER_MAX_COMPOSE_ARITY", env)


class ProcessTreeTest(unittest.TestCase):
    def test_real_process_session(self):
        rows = supervisor.process_rows()
        current = [row for row in rows if row[0] == os.getpid()]
        self.assertEqual(len(current), 1)
        self.assertEqual(current[0][2], os.getsid(os.getpid()))
        child = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"],
                                 stdin=subprocess.PIPE, start_new_session=True)
        try:
            child_rows = [row for row in supervisor.process_rows() if row[0] == child.pid]
            self.assertEqual(len(child_rows), 1)
            self.assertEqual(child_rows[0][2], child.pid)
        finally:
            child.stdin.close()
            child.wait()

    def test_descendants_and_session_members(self):
        rows = [[10, 1, 10, 5], [11, 10, 10, 7], [12, 11, 99, 9],
                [13, 1, 10, 11], [14, 1, 14, 13]]
        self.assertEqual(supervisor.process_tree(rows, 10), {10, 11, 12, 13})

    def test_kills_observed_set_and_group(self):
        with patch.object(supervisor.os, "kill") as kill, patch.object(supervisor.os, "killpg") as killpg:
            supervisor.kill_tree(10, {10, 11})
        kill.assert_has_calls([call(10, supervisor.signal.SIGKILL), call(11, supervisor.signal.SIGKILL)], any_order=True)
        self.assertEqual(kill.call_count, 2)
        killpg.assert_called_once_with(10, supervisor.signal.SIGKILL)


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / "input"
        self.source.write_bytes(b"verified")
        self.pin = {"path": str(self.source), "size": 8, "sha256": hashlib.sha256(b"verified").hexdigest()}

    def test_verified_snapshot_and_exclusive_output(self):
        target = self.root / "snapshot"
        supervisor.snapshot(self.pin, target)
        self.assertEqual(target.read_bytes(), b"verified")
        with self.assertRaises(FileExistsError):
            supervisor.snapshot(self.pin, target)

    def test_bad_digest_rejected(self):
        with self.assertRaises(ValueError):
            supervisor.snapshot({**self.pin, "sha256": "0" * 64}, self.root / "snapshot")

    def test_oversize_rejected(self):
        with self.assertRaises(ValueError):
            supervisor.snapshot({**self.pin, "size": 7}, self.root / "snapshot")

    def test_source_symlink_rejected(self):
        link = self.root / "link"
        link.symlink_to(self.source)
        with self.assertRaises(OSError):
            supervisor.snapshot({**self.pin, "path": str(link)}, self.root / "snapshot")


if __name__ == "__main__":
    unittest.main()
