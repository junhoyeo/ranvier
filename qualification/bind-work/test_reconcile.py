# SPDX-License-Identifier: AGPL-3.0-or-later
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import reconcile

HERE = Path(__file__).resolve().parent
PROFILE = HERE.parents[1] / "proofs" / "general-move-v3" / "profile"


def load(name):
    return json.loads((HERE / "evidence" / name).read_text())


def failed(report):
    return {c["check"] for c in report["checks"] if not c["ok"]}


class Case(unittest.TestCase):
    def run_rec(self, mutate_meter=None, mutate_canonical=None, profile=PROFILE):
        meter, canonical = load("meter.json"), load("canonical.json")
        if mutate_meter:
            mutate_meter(meter)
        if mutate_canonical:
            mutate_canonical(canonical)
        return reconcile.reconcile(meter, canonical, profile)

    def test_recorded_evidence_passes(self):
        report = self.run_rec()
        self.assertTrue(report["all_checks_passed"])
        self.assertEqual(report, load("report.json"))
        a = report["abstract_units"]
        self.assertEqual(a["total_bind_batch"], a["batch_fixed"] + a["witness_byte"] * a["witness_bytes"] + a["bind_work"])

    def test_no_machine_paths_in_evidence(self):
        for name in ("meter.json", "canonical.json", "report.json"):
            text = (HERE / "evidence" / name).read_text()
            self.assertNotIn("/Users/", text)
            self.assertNotIn("/Volumes/", text)

    def test_wrong_identity_fails(self):
        cases = [
            (lambda m: m["guest_elf"].update(sha256="0" * 64), "guest ELF equals pin"),
            (lambda m: m["request"].update(bytes=1), "request equals pinned digest and length"),
            (lambda m: m["execute_host"].update(sha256="0" * 64), "execute host equals pin"),
            (lambda m: m["gas_host"].update(sha256="0" * 64), "gas host equals pin"),
            (lambda m: m["execute_runs"][0].update(public_bytes=905), "every run has the pinned public length and digest"),
            (lambda m: m["gas_run"].update(public_sha256="1" * 64), "every run has the pinned public length and digest"),
            (lambda m: m["execute_runs"][1].update(global_clk=1), "global_clk repeats"),
            (lambda m: m["execute_runs"][0].update(exit=1), "two execute runs, exit 0"),
        ]
        for mutate, name in cases:
            self.assertIn(name, failed(self.run_rec(mutate_meter=mutate)), name)

    def test_unsupported_or_changed_canonical_decode_fails(self):
        cases = [
            (lambda c: c.update(envelope="Execute"), "canonical decode is a Bind envelope"),
            (lambda c: c.update(profile_sha3="0" * 64), "canonical profile equals pin"),
            (lambda c: c.update(request_sha3="0" * 64), "canonical request length and sha3-256 equal pin"),
            (lambda c: c.update(witness_bytes=c["witness_bytes"] + 1), "canonical witness length equals pin"),
            (lambda c: c.update(witness_cap=1), "witness within profile cap"),
            (lambda c: c.update(bind_work=c["bind_work"] + 1), "total equals evaluate_cost + bind_work"),
            (lambda c: c.update(batch_budget=1), "total within batch budget"),
            (lambda c: c.update(evaluate_cost_no_items_no_deposits=0), "evaluate_cost equals batch_fixed + witness_byte * witness_bytes"),
        ]
        for mutate, name in cases:
            self.assertIn(name, failed(self.run_rec(mutate_canonical=mutate)), name)

    def test_larger_self_consistent_limits_differ_from_the_reference_decode(self):
        for field in ("witness_cap", "batch_budget"):
            report = self.run_rec(mutate_canonical=lambda c: c.update({field: 2 * c[field]}))
            self.assertFalse(report["all_checks_passed"], field)

    def test_profile_tamper_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copytree(PROFILE, tmp, dirs_exist_ok=True)
            path = Path(tmp) / "profile.bcs"
            raw = bytearray(path.read_bytes())
            raw[100] ^= 1
            path.write_bytes(raw)
            self.assertIn("profile.bcs sha3-256 equals pin", failed(self.run_rec(profile=tmp)))


if __name__ == "__main__":
    unittest.main()
