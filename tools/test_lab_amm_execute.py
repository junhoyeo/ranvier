#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Small local tests for the capped lab host; no guest or proof runs."""
import os
import sys
import tempfile
import unittest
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
        runner.run_capped([sys.executable, "-c", "import os;os.write(1,b'out');os.write(2,b'err')"], d, 10)
        self.assertEqual((d / "stdout.log").read_bytes(), b"out")
        self.assertEqual((d / "stderr.log").read_bytes(), b"err")

    def test_stdout_overflow_kills_child_and_preserves_bounded_log(self):
        d = self.new_dir()
        with self.assertRaisesRegex(RuntimeError, "limit exceeded"):
            runner.run_capped([sys.executable, "-c", "import os;os.write(1,b'x'*5000)"], d, 20)
        self.assertLessEqual((d / "stdout.log").stat().st_size, 20)
        self.assertFalse((d / "COMPLETE").exists())

    def test_stderr_overflow_kills_child_and_preserves_bounded_log(self):
        d = self.new_dir()
        original = runner.STDERR_MAX
        try:
            runner.STDERR_MAX = 20
            with self.assertRaisesRegex(RuntimeError, "limit exceeded"):
                runner.run_capped([sys.executable, "-c", "import os;os.write(2,b'x'*5000)"], d, 20)
        finally:
            runner.STDERR_MAX = original
        self.assertLessEqual((d / "stderr.log").stat().st_size, 20)
        self.assertFalse((d / "COMPLETE").exists())


if __name__ == "__main__":
    unittest.main()
