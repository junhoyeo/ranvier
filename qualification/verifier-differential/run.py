#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Capture separate process output and input/build identities for each profile."""
import argparse
import hashlib
import json
import pathlib
import subprocess


def digest(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def identity(path):
    path = str(pathlib.Path(path).resolve(strict=True))
    return {"path": path, "sha256": digest(path)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("inventory")
    parser.add_argument("output", help="new output directory")
    parser.add_argument("--binary", required=True)
    parser.add_argument("--lock", required=True)
    parser.add_argument("--harness-source", required=True, help="immutable source archive")
    parser.add_argument("--verifier-source", required=True, help="immutable source archive")
    parser.add_argument("--build-evidence", required=True, help="immutable build log and Cargo metadata archive")
    parser.add_argument("--non-verifier-lock", required=True, help="canonical non-verifier dependency and feature graph")
    args = parser.parse_args()
    inventory = json.loads(pathlib.Path(args.inventory).read_text(encoding="utf-8"))
    output = pathlib.Path(args.output).resolve()
    output.mkdir()  # fail rather than overwrite evidence
    artifacts = {key: identity(getattr(args, key)) for key in ("binary", "lock", "harness_source", "verifier_source", "build_evidence", "non_verifier_lock")}
    receipt = {"inventory_sha256": digest(args.inventory), "artifacts": artifacts, "runs": []}
    for profile in inventory["profiles"]:
        cases = [c["path"] for c in inventory["cases"] if profile in c["expected"]]
        for case in inventory["cases"]:
            if digest(case["path"]) != case["sha256"]:
                raise ValueError(f"input changed: {case['path']}")
        argv = [artifacts["binary"]["path"], "verify", profile, *cases]
        stdout, stderr = output / f"{profile}.jsonl", output / f"{profile}.stderr"
        with stdout.open("xb") as so, stderr.open("xb") as se:
            process = subprocess.run(argv, stdout=so, stderr=se, check=False)
        receipt["runs"].append({"profile": profile, "argv": argv, "exit_code": process.returncode,
                                "stdout_path": str(stdout), "stdout_sha256": digest(stdout),
                                "stderr_path": str(stderr), "stderr_sha256": digest(stderr)})
        (output / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        if process.returncode:
            raise SystemExit(f"profile {profile} failed with status {process.returncode}")
    for artifact in artifacts.values():
        if digest(artifact["path"]) != artifact["sha256"]:
            raise ValueError("build artifact changed during run")


if __name__ == "__main__":
    main()
