#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare two complete derived-local-profile runs; never production proof."""
import hashlib
import json
import os
import pathlib
import sys


def digest(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def main():
    if len(sys.argv) != 4:
        raise ValueError("usage: compare.py INVENTORY BASELINE_RECEIPT PATCHED_RECEIPT")
    inventory_path, old_path, new_path = sys.argv[1:]
    if os.path.samefile(old_path, new_path):
        raise ValueError("receipts are the same file")
    inv = json.loads(pathlib.Path(inventory_path).read_text(encoding="utf-8"))
    if inv["scope"] != "derived-local-diagnostic":
        raise ValueError("unsupported scope")
    expected = {}
    for case in inv["cases"]:
        if case["path"] in expected or digest(case["path"]) != case["sha256"]:
            raise ValueError("duplicate/modified case")
        if case["expected"]["outcome"] not in {"accept", "verify_error", "decode_error"}:
            raise ValueError("invalid expected outcome")
        if case["expected"]["outcome"] != "accept" and not case["expected"].get("major_name"):
            raise ValueError("missing expected error code")
        expected[case["path"]] = case
    if not expected:
        raise ValueError("empty inventory")
    for item in (inv["features"], inv["gas"]):
        if digest(item["path"]) != item["sha256"]:
            raise ValueError("configuration bytes changed")
    receipts = [json.loads(pathlib.Path(p).read_text(encoding="utf-8")) for p in (old_path, new_path)]
    rows = []
    for receipt in receipts:
        if receipt["inventory_sha256"] != digest(inventory_path):
            raise ValueError("inventory mismatch")
        for name in ("binary", "lock", "harness_source", "verifier_source", "build_evidence", "non_verifier_lock"):
            item = receipt["artifacts"][name]
            if digest(item["path"]) != item["sha256"]:
                raise ValueError("modified artifact " + name)
        run = receipt["run"]
        argv = [receipt["artifacts"]["binary"]["path"], inv["features"]["path"], inv["gas"]["path"], *expected]
        if run["argv"] != argv or run["exit_code"] != 0:
            raise ValueError("process failed or command mismatch")
        for field in ("stdout", "stderr"):
            if digest(run[field + "_path"]) != run[field + "_sha256"]:
                raise ValueError("process output changed")
        found = {}
        with open(run["stdout_path"], encoding="utf-8") as stream:
            for line in stream:
                row = json.loads(line)
                path = row["path"]
                if path not in expected or path in found or row["sha256"] != expected[path]["sha256"]:
                    raise ValueError("unexpected, repeated or altered case")
                for field, value in (("features_sha256", inv["features"]["sha256"]),
                                     ("gas_sha256", inv["gas"]["sha256"]),
                                     ("verifier_config_bcs_sha256", inv["verifier_config_bcs_sha256"]),
                                     ("deserializer_config_bcs_sha256", inv["deserializer_config_bcs_sha256"])):
                    if row[field] != value:
                        raise ValueError("configuration identity mismatch: " + field)
                result = row["result"]
                if result["outcome"] == "panic" or result.get("major_name") == "VERIFIER_INVARIANT_VIOLATION":
                    raise ValueError("panic or invariant violation")
                for field, value in expected[path]["expected"].items():
                    if result.get(field) != value:
                        raise ValueError("unexpected result for " + path)
                found[path] = row
        if found.keys() != expected.keys():
            raise ValueError("incomplete result matrix")
        rows.append(found)
    old, new = receipts
    for name in ("binary", "verifier_source"):
        a, b = old["artifacts"][name], new["artifacts"][name]
        if os.path.samefile(a["path"], b["path"]) or a["sha256"] == b["sha256"]:
            raise ValueError("baseline and patched " + name + " are not distinct")
    for name in ("harness_source", "non_verifier_lock"):
        if old["artifacts"][name]["sha256"] != new["artifacts"][name]["sha256"]:
            raise ValueError("mismatched " + name)
    outputs = [r["run"][key] for r in receipts for key in ("stdout_path", "stderr_path")]
    for index, path in enumerate(outputs):
        if any(os.path.samefile(path, other) for other in outputs[:index]):
            raise ValueError("output files must be distinct")
    differences = [path for path in expected if rows[0][path] != rows[1][path]]
    for path in differences:
        print(json.dumps({"path": path, "baseline": rows[0][path], "patched": rows[1][path]}, sort_keys=True))
    print(f"derived-local-diagnostic compared={len(expected)} differences={len(differences)}; not production qualification", file=sys.stderr)
    return bool(differences)


if __name__ == "__main__":
    sys.exit(main())
