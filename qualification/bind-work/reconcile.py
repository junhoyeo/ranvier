#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reconcile a bind-work meter record with the canonical decode of the fixture.

usage: reconcile.py METER.json CANONICAL.json PROFILE_DIR [OUT.json]

METER comes from measure.py. CANONICAL is the output of the Rust example
`bind_work_canonical`, which decodes the request and profile with the
repository types and calls the repository's `evaluate_cost`. Expected values
come from pins.json for this one fixture, not from the command line.

The report keeps abstract profile units and observed execute-only counters
apart. It asserts no cost attribution, price, fee or funding. Exit status is
nonzero if any check fails.
"""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def reconcile(meter, canonical, profile_dir):
    pins = json.loads((HERE / "pins.json").read_text())
    profile_dir = Path(profile_dir)
    checks = []

    def check(name, ok):
        checks.append({"check": name, "ok": bool(ok)})

    profile_bcs = (profile_dir / "profile.bcs").read_bytes()
    check("profile.bcs sha3-256 equals pin", hashlib.sha3_256(profile_bcs).hexdigest() == pins["profile_sha3"])
    check("profile-sha3.bin equals pin", (profile_dir / "profile-sha3.bin").read_bytes().hex() == pins["profile_sha3"])

    check("meter schema", meter.get("schema") == "ranvier/bind-work-meter/v1")
    check("guest ELF equals pin", meter["guest_elf"]["sha256"] == pins["guest_elf"]["sha256"])
    check("request equals pinned digest and length",
          meter["request"]["sha256"] == pins["request"]["sha256"] and meter["request"]["bytes"] == pins["request"]["bytes"])
    check("execute host equals pin", meter["execute_host"]["sha256"] == pins["execute_host_sha256"])
    check("gas host equals pin", meter["gas_host"]["sha256"] == pins["gas_host_sha256"])
    pv = pins["public_values"]
    runs, gas = meter["execute_runs"], meter["gas_run"]
    check("two execute runs, exit 0", len(runs) == 2 and all(x["exit"] == 0 for x in runs))
    check("global_clk repeats", len({x["global_clk"] for x in runs}) == 1)
    check("gas run exit 0 with PGU", gas["exit"] == 0 and gas["pgu"] > 0)
    check("every run has the pinned public length and digest",
          all(x["public_bytes"] == pv["bytes"] and x["public_sha256"] == pv["sha256"] for x in runs + [gas]))

    # This tool compares one fixture, so even a self-consistent change to a
    # reported limit must differ from the reviewed decoder output.
    expected = json.loads((HERE / "evidence" / "canonical.json").read_text())
    check("canonical fields match the reference decode", canonical == expected)
    c = canonical
    check("canonical schema", c.get("schema") == "ranvier/bind-work-canonical/v1")
    check("canonical profile equals pin", c["profile_sha3"] == pins["profile_sha3"])
    check("canonical request length and sha3-256 equal pin",
          c["request_bytes"] == pins["request"]["bytes"] and c["request_sha3"] == pins["request"]["sha3_256"])
    check("canonical decode is a Bind envelope", c["envelope"] == "Bind")
    check("canonical witness length equals pin", c["witness_bytes"] == pins["request"]["witness_bytes"])
    check("witness within profile cap", c["witness_bytes"] <= c["witness_cap"])
    expected_batch = c["batch_fixed"] + c["witness_byte"] * c["witness_bytes"]
    check("evaluate_cost equals batch_fixed + witness_byte * witness_bytes",
          c["evaluate_cost_no_items_no_deposits"] == expected_batch)
    check("total equals evaluate_cost + bind_work", c["total_bind_batch"] == expected_batch + c["bind_work"])
    check("total within batch budget", c["total_bind_batch"] <= c["batch_budget"])

    return {
        "profile_sha3": pins["profile_sha3"],
        "abstract_units": {k: c[k] for k in (
            "batch_fixed", "witness_byte", "witness_bytes", "evaluate_cost_no_items_no_deposits",
            "bind_work", "total_bind_batch", "batch_budget")},
        "observed_execute_only": {"global_clk": runs[0]["global_clk"], "pgu": gas["pgu"],
                                  "sdk_instructions": gas["sdk_instructions"], "syscalls": gas["syscalls"]},
        "comparison": {
            "bind_work_equals_batch_fixed": c["bind_work"] == c["batch_fixed"],
            "observed_pgu_over_total_bind_batch": round(gas["pgu"] / c["total_bind_batch"], 4),
            "scope": "one fixture, one sample; observed PGU is a whole-guest estimate; no marginal attribution",
        },
        "checks": checks,
        "all_checks_passed": all(x["ok"] for x in checks),
    }


def main(argv):
    if len(argv) not in (4, 5):
        raise SystemExit(__doc__)
    report = reconcile(json.loads(Path(argv[1]).read_text()), json.loads(Path(argv[2]).read_text()), argv[3])
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if len(argv) == 5:
        with open(argv[4], "x") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
