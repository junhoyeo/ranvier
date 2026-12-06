#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check the local I/O pair and both guest host outputs against prepared public bytes.

Run the generic calibration manifest comparator separately with independently
pinned manifest digests. This script does not authenticate capture provenance.
"""
import argparse
import json
import re
from pathlib import Path


def read_case(setup, capture, prepared, public_path, gas_log, clock_log):
    if (capture / "COMPLETE").read_bytes() != b"fixture-self-consistent diagnostic\n":
        raise ValueError("capture is incomplete")
    facts = json.loads((capture / "facts.json").read_text())
    signed = (setup / "transactions.bcs").read_bytes()
    parent = (setup / "parent.bcs").read_bytes()
    witness = (capture / "witness.bcs").read_bytes()
    if facts["signed_bytes"] != len(signed) or facts["witness_bytes"] != len(witness):
        raise ValueError("capture size mismatch")
    expected = (prepared / "expected-public.bcs").read_bytes()
    if public_path.read_bytes() != expected:
        raise ValueError("execute-host public values differ")
    gas_lines = re.findall(r"^pgu=(\d+) instructions=(\d+) exit=(\d+) public_hex=([0-9a-f]*)$",
                           gas_log.read_text(), flags=re.MULTILINE)
    if len(gas_lines) != 1 or gas_lines[0][2] != "0" or bytes.fromhex(gas_lines[0][3]) != expected:
        raise ValueError("proving-gas host output differs or failed")
    clocks = re.findall(r"SP1 execution: exit=(\d+), global_clk=(\d+), elapsed_ms=(\d+), public_bytes=(\d+)",
                        clock_log.read_text())
    if len(clocks) != 1 or clocks[0][0] != "0" or int(clocks[0][3]) != len(expected):
        raise ValueError("execute-host report differs or failed")
    facts["pgu"] = int(gas_lines[0][0])
    facts["instructions"] = int(gas_lines[0][1])
    facts["global_clk"] = int(clocks[0][1])
    return facts, parent, signed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("setup", "capture", "prepared", "public", "gas-log", "clock-log"):
        for case in ("low", "high"):
            parser.add_argument(f"--{case}-{name}", type=Path, required=True)
    a = parser.parse_args()
    rows = []
    for side in ("low", "high"):
        rows.append(read_case(*(getattr(a, f"{side}_{name}") for name in
            ("setup", "capture", "prepared", "public", "gas_log", "clock_log"))))
    low, high = rows
    if low[1] != high[1] or low[0]["parent_root"] != high[0]["parent_root"]:
        raise ValueError("parents differ")
    if len(low[2]) != len(high[2]) or low[2] == high[2]:
        raise ValueError("signed transaction lengths differ or transactions are identical")
    if (low[0]["count"] * 10 != high[0]["count"]
        or low[0]["population"] != high[0]["population"]
        or high[0]["population"] != high[0]["count"]):
        raise ValueError("not an N/10N pair from one population")
    from residual import calculate
    result = calculate(low[0], high[0])
    print(json.dumps({"low": low[0], "high": high[0], "residual": result}, indent=2))


if __name__ == "__main__":
    main()
