#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare complete runs only against an independently frozen inventory."""
import hashlib
import json
import pathlib
import sys

REQUIRED = {"fixture-100", "fixture-500", "fixture-1000", "fixture-2350",
            "amm", "clmm", "framework", "missing-direct", "missing-transitive",
            "missing-generic", "extraneous", "duplicate", "multiple-fault", "native"}


def digest(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def read_json(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def main():
    if len(sys.argv) != 4:
        raise ValueError("usage: compare.py INVENTORY.json BASELINE_RECEIPT.json PATCHED_RECEIPT.json")
    inventory_path, old_receipt_path, new_receipt_path = sys.argv[1:]
    if pathlib.Path(old_receipt_path).resolve() == pathlib.Path(new_receipt_path).resolve():
        raise ValueError("receipts must be distinct")
    inventory = read_json(inventory_path)
    profiles = inventory["profiles"]
    if not {"default", "unbounded", "production"}.issubset(profiles):
        raise ValueError("inventory must pin default, unbounded and actual production profiles")
    matrix = {}
    tags = set()
    for case in inventory["cases"]:
        path = case["path"]
        if digest(path) != case["sha256"]:
            raise ValueError(f"input hash mismatch: {path}")
        tags.update(case["tags"])
        for profile, expected in case["expected"].items():
            key = (path, profile)
            if key in matrix or profile not in profiles:
                raise ValueError(f"duplicate or unknown inventory case: {key}")
            if expected["outcome"] not in {"accept", "verify_error", "decode_error"}:
                raise ValueError(f"invalid expected outcome: {key}")
            if expected["outcome"] != "accept" and not expected.get("major_name"):
                raise ValueError(f"missing expected error status: {key}")
            matrix[key] = (case, expected)
        if set(case["expected"]) != set(profiles):
            raise ValueError(f"every profile must be expected for {path}")
    if missing := REQUIRED - tags:
        raise ValueError(f"missing required corpus classes: {sorted(missing)}")
    receipts = [read_json(old_receipt_path), read_json(new_receipt_path)]
    results = []
    for receipt in receipts:
        if receipt["inventory_sha256"] != digest(inventory_path):
            raise ValueError("receipt references a different inventory")
        for name in ("binary", "lock", "harness_source", "verifier_source"):
            item = receipt["artifacts"][name]
            if digest(item["path"]) != item["sha256"]:
                raise ValueError(f"receipt artifact changed: {name}")
        rows = {}
        seen_profiles = set()
        for run in receipt["runs"]:
            profile = run["profile"]
            if profile in seen_profiles or profile not in profiles:
                raise ValueError("missing, duplicate or unknown process profile")
            seen_profiles.add(profile)
            expected_argv = [receipt["artifacts"]["binary"]["path"], "verify", profile,
                             *[c["path"] for c in inventory["cases"] if profile in c["expected"]]]
            if run["argv"] != expected_argv:
                raise ValueError("process command does not match matrix and binary")
            if run["exit_code"] != 0 or digest(run["stdout_path"]) != run["stdout_sha256"] or digest(run["stderr_path"]) != run["stderr_sha256"]:
                raise ValueError("failed or modified process output")
            with open(run["stdout_path"], encoding="utf-8") as stream:
                for line in stream:
                    row = json.loads(line)
                    key = (row["path"], row["config"])
                    if key in rows or key not in matrix or row["config"] != run["profile"]:
                        raise ValueError(f"unexpected or duplicate result: {key}")
                    case, expected = matrix[key]
                    if row["sha256"] != case["sha256"] or row["config_debug"] != profiles[key[1]]["config_debug"]:
                        raise ValueError(f"input or config mismatch: {key}")
                    result = row["result"]
                    if result["outcome"] == "panic" or result.get("major_name") == "VERIFIER_INVARIANT_VIOLATION":
                        raise ValueError(f"panic/invariant: {key}")
                    for field, value in expected.items():
                        if result.get(field) != value:
                            raise ValueError(f"unexpected status for {key}: {field}")
                    rows[key] = row
        if seen_profiles != set(profiles) or rows.keys() != matrix.keys():
            raise ValueError(f"incomplete matrix: missing={matrix.keys() - rows.keys()}")
        results.append(rows)
    a, b = receipts
    if a["artifacts"]["binary"]["sha256"] == b["artifacts"]["binary"]["sha256"]:
        raise ValueError("baseline and patched binaries must differ")
    if a["artifacts"]["verifier_source"]["sha256"] == b["artifacts"]["verifier_source"]["sha256"]:
        raise ValueError("baseline and patched verifier snapshots must differ")
    if a["artifacts"]["harness_source"]["sha256"] != b["artifacts"]["harness_source"]["sha256"]:
        raise ValueError("harness source must match")
    if {pathlib.Path(r["stdout_path"]).resolve() for r in a["runs"]} & {pathlib.Path(r["stdout_path"]).resolve() for r in b["runs"]}:
        raise ValueError("baseline and patched outputs must be distinct")
    differences = [key for key in matrix if results[0][key] != results[1][key]]
    for key in differences:
        print(json.dumps({"case": key, "baseline": results[0][key], "patched": results[1][key]}, sort_keys=True))
    print(f"compared={len(matrix)} differences={len(differences)}", file=sys.stderr)
    return bool(differences)


if __name__ == "__main__":
    sys.exit(main())
