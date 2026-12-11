#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Portable isolation guards; real fixture/VM parity is a separate gate."""
import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("research_prepare", HERE / "prepare.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class IsolationGuards(unittest.TestCase):
    def run_prepare(self, output):
        return subprocess.run([sys.executable, str(HERE / "prepare.py"),
                               "/missing-upstream", "/missing-cache", str(output)],
                              capture_output=True, text=True)

    def test_existing_destination_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "existing"
            target.mkdir()
            sentinel = target / "owned"
            sentinel.write_bytes(b"preserve")
            result = self.run_prepare(target)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("output already exists", result.stderr)
            self.assertEqual(sentinel.read_bytes(), b"preserve")

    def test_source_checkout_destination_is_rejected_before_upstream_access(self):
        target = MODULE.ROOT / ".native-validation-forbidden-test"
        self.assertFalse(target.exists())
        result = self.run_prepare(target)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("output must be outside", result.stderr)
        self.assertFalse(target.exists())

    def test_symlink_destination_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "link"
            target.symlink_to(Path(directory) / "absent")
            result = self.run_prepare(target)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("output already exists", result.stderr)
            self.assertTrue(target.is_symlink())

    def test_patch_digest_substitution_is_rejected(self):
        import hashlib
        actual = hashlib.sha256((HERE / "aptos-vm.patch").read_bytes()).hexdigest()
        MODULE.require_digest("patch", actual, MODULE.PATCH)
        with self.assertRaisesRegex(SystemExit, "unexpected patch digest"):
            MODULE.require_digest("patch", "0" * 64, MODULE.PATCH)

    def test_builder_rejects_a_checkout_even_with_overlay_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".git").mkdir()
            marker = root / ".native-validation/aptos-vm/src/native_validation.rs"
            marker.parent.mkdir(parents=True)
            marker.write_text("test-only")
            result = subprocess.run(["sh", str(HERE / "build_guest.sh"), str(root),
                                     "/missing-rustc"], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("expected native validation research stage", result.stderr)
            self.assertFalse((root / "target").exists())


if __name__ == "__main__":
    unittest.main()
