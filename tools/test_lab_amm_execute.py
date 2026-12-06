#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Small local tests for the capped lab host; no guest or proof runs."""
import os
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

import lab_amm_execute as runner


class CappedHostTests(unittest.TestCase):
    def new_dir(self):
        # Preserve these small test artifacts for inspection.
        return Path(tempfile.mkdtemp(prefix="ranvier-lab-host-test-"))

    def test_fifo_is_rejected_without_blocking(self):
        d = self.new_dir()
        os.mkfifo(d / "fifo")
        with self.assertRaisesRegex(ValueError, "regular file"):
            runner.bounded_read(d / "fifo", 10)

    def test_two_pipes_are_drained_and_retained(self):
        d = self.new_dir()
        runner.run_capped([sys.executable, "-c", "import os;os.write(1,b'out');os.write(2,b'err')"], d, 10, "test")
        self.assertEqual((d / "test.stdout.log").read_bytes(), b"out")
        self.assertEqual((d / "test.stderr.log").read_bytes(), b"err")

    def test_stdout_overflow_kills_child_and_preserves_bounded_log(self):
        d = self.new_dir()
        with self.assertRaisesRegex(RuntimeError, "limit exceeded"):
            runner.run_capped([sys.executable, "-c", "import os;os.write(1,b'x'*5000)"], d, 20, "test")
        self.assertLessEqual((d / "test.stdout.log").stat().st_size, 20)
        self.assertFalse((d / "COMPLETE").exists())

    def test_stderr_overflow_kills_child_and_preserves_bounded_log(self):
        d = self.new_dir()
        original = runner.STDERR_MAX
        try:
            runner.STDERR_MAX = 20
            with self.assertRaisesRegex(RuntimeError, "limit exceeded"):
                runner.run_capped([sys.executable, "-c", "import os;os.write(2,b'x'*5000)"], d, 20, "test")
        finally:
            runner.STDERR_MAX = original
        self.assertLessEqual((d / "test.stderr.log").stat().st_size, 20)
        self.assertFalse((d / "COMPLETE").exists())

    def assert_failure_reaps_child(self, selector_factory):
        d = self.new_dir()
        spawned = []
        real_spawn = os.posix_spawn
        def capture(*args, **kwargs):
            pid = real_spawn(*args, **kwargs)
            spawned.append(pid)
            return pid
        with patch.object(runner.os, "posix_spawn", side_effect=capture), \
             patch.object(runner.selectors, "DefaultSelector", side_effect=selector_factory):
            with self.assertRaisesRegex(RuntimeError, "injected"):
                runner.run_capped([sys.executable, "-c", "import signal;signal.pause()"], d, 20, "test")
        self.assertEqual(len(spawned), 1)
        with self.assertRaises(ChildProcessError):
            os.waitpid(spawned[0], os.WNOHANG)
        self.assertFalse((d / "COMPLETE").exists())

    def test_selector_setup_failure_reaps_live_child(self):
        def fail():
            raise RuntimeError("injected setup failure")
        self.assert_failure_reaps_child(fail)

    def test_interrupted_live_child_is_killed_and_reaped(self):
        class BrokenSelector(runner.selectors.DefaultSelector):
            def select(self, *args, **kwargs):
                raise RuntimeError("injected live failure")
        self.assert_failure_reaps_child(BrokenSelector)

    def test_completion_marker_atomic_publish_and_failure(self):
        d = self.new_dir()
        with patch.object(runner.os, "link", side_effect=OSError("injected")):
            with self.assertRaises(OSError):
                runner.publish_completion(d, b"complete")
        self.assertFalse((d / "COMPLETE").exists())
        success = self.new_dir()
        runner.publish_completion(success, b"complete")
        self.assertEqual((success / "COMPLETE").read_bytes(), b"complete")


if __name__ == "__main__":
    unittest.main()
