#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare two complete JSONL verifier results without treating crashes as rejection."""
import json
import sys


def load(path):
    result = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            record = json.loads(line)
            key = (record["path"], record["config"])
            if key in result:
                raise ValueError(f"duplicate case: {key}")
            if record["result"]["outcome"] == "panic" or record["result"].get("major_name") == "VERIFIER_INVARIANT_VIOLATION":
                raise ValueError(f"panic/invariant violation: {key}")
            result[key] = record
    if not result:
        raise ValueError("empty results")
    return result


def main():
    if len(sys.argv) != 3:
        raise ValueError("usage: compare.py BASELINE.jsonl PATCHED.jsonl")
    baseline, patched = map(load, sys.argv[1:])
    if baseline.keys() != patched.keys():
        raise ValueError(f"case mismatch: baseline-only={baseline.keys() - patched.keys()}, patched-only={patched.keys() - baseline.keys()}")
    differences = [key for key in baseline if baseline[key] != patched[key]]
    for key in differences:
        print(json.dumps({"case": key, "baseline": baseline[key], "patched": patched[key]}, sort_keys=True))
    print(f"compared={len(baseline)} differences={len(differences)}", file=sys.stderr)
    return bool(differences)


if __name__ == "__main__":
    sys.exit(main())
