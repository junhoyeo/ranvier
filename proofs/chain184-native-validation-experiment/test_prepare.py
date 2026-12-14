#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Portable isolation guards; real fixture/VM parity is a separate gate."""
import importlib.util
import json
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

    def test_exact_pin_patch_digest_is_pinned(self):
        import hashlib
        actual = hashlib.sha256((HERE / "aptos-vm-exact-pin.patch").read_bytes()).hexdigest()
        MODULE.require_digest("exact-pin patch", actual, MODULE.EXACT_PIN_PATCH)

    def test_exact_pin_flag_keeps_the_destination_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "existing"
            target.mkdir()
            result = subprocess.run([sys.executable, str(HERE / "prepare.py"), "--exact-pin",
                                     "/missing-upstream", "/missing-cache", str(target)],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("output already exists", result.stderr)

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


class CompareGuards(unittest.TestCase):
    """compare_adoption.py must fail on any missing, extra or malformed case."""

    def write(self, directory, cases):
        directory.mkdir()
        for case, fields in cases.items():
            row = {"case": case, "skipped": False, "error": None, "txns": 2,
                   "statuses": ["Keep(Success)"] * 2, "output_digests": ["aa", "bb"],
                   "block_digest": "cc", "reads": [["slot resource A", "slot resource B"], ["slot resource C"]],
                   "violations": [], "parallel_equals_serial": True, "chain_equals_block": True}
            row.update(fields)
            (directory / f"{case}.json").write_text(json.dumps(row))
        (directory / "summary.json").write_text(json.dumps({"runs": len(cases), "skipped": [], "problems": []}))

    def compare(self, baseline, other):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.write(root / "baseline", baseline)
            self.write(root / "other", other)
            return subprocess.run([sys.executable, str(HERE / "compare_adoption.py"),
                                   str(root / "baseline"), str(root / "other")],
                                  capture_output=True, text=True)

    def test_equal_reports_pass_and_read_differences_do_not_fail(self):
        same = {"base": {}}
        self.assertEqual(self.compare(same, same).returncode, 0)
        reordered = {"base": {"reads": [["slot resource B", "slot resource A"], ["slot resource C"]]}}
        result = self.compare(same, reordered)
        self.assertEqual(result.returncode, 0)
        self.assertIn("same key set, different order or repeats", result.stdout)

    def test_comparison_requires_completed_run_directories(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for label in ("baseline", "other"):
                self.write(root / label, {"base": {}, "last_case": {}})
                (root / label / "last_case.json").unlink()
            run = subprocess.run([sys.executable, str(HERE / "compare_adoption.py"),
                                  str(root / "baseline"), str(root / "other")], capture_output=True, text=True)
            self.assertNotEqual(run.returncode, 0)
            self.assertIn("incomplete", run.stderr)

    def test_matching_unsuccessful_rows_are_not_evidence_of_parity(self):
        for change in ({"error": "unfinished"}, {"skipped": True}, {"parallel_equals_serial": False}):
            with self.subTest(change=change):
                same = {"base": change}
                self.assertNotEqual(self.compare(same, same).returncode, 0)

    def test_changed_output_fails(self):
        result = self.compare({"base": {}}, {"base": {"output_digests": ["aa", "dd"]}})
        self.assertEqual(result.returncode, 1)
        self.assertIn("OUTPUT_MISMATCHES", result.stdout)

    def test_missing_and_extra_cases_fail(self):
        missing = self.compare({"base": {}, "other_case": {}}, {"base": {}})
        self.assertEqual(missing.returncode, 1)
        self.assertIn("MISSING", missing.stdout)
        extra = self.compare({"base": {}}, {"base": {}, "other_case": {}})
        self.assertEqual(extra.returncode, 1)
        self.assertIn("EXTRA", extra.stdout)

    def test_truncated_report_fails_instead_of_being_zipped(self):
        short = {"txns": 1, "statuses": ["Keep(Success)"], "output_digests": ["aa"],
                 "reads": [["slot resource A", "slot resource B"]]}
        result = self.compare({"base": {}}, {"base": short})
        self.assertEqual(result.returncode, 1)
        self.assertIn("OUTPUT_MISMATCHES", result.stdout)

    def test_report_with_a_missing_list_entry_is_malformed(self):
        result = self.compare({"base": {}}, {"base": {"reads": [["slot resource A", "slot resource B"]]}})
        self.assertEqual(result.returncode, 1)
        self.assertIn("SHAPE_PROBLEMS", result.stdout)


if __name__ == "__main__":
    unittest.main()
