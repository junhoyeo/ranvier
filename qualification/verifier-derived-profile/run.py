#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Capture one complete derived-profile run and its immutable identities."""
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
    parser.add_argument("output")
    for option in ("binary", "lock", "harness-source", "verifier-source", "build-evidence", "non-verifier-lock"):
        parser.add_argument("--" + option, required=True)
    args = parser.parse_args()
    inv = json.loads(pathlib.Path(args.inventory).read_text(encoding="utf-8"))
    for item in (inv["features"], inv["gas"], *inv["cases"]):
        if digest(item["path"]) != item["sha256"]:
            raise ValueError("input hash mismatch: " + item["path"])
    out = pathlib.Path(args.output).resolve()
    out.mkdir()
    artifacts = {key: identity(getattr(args, key)) for key in ("binary", "lock", "harness_source", "verifier_source", "build_evidence", "non_verifier_lock")}
    argv = [artifacts["binary"]["path"], inv["features"]["path"], inv["gas"]["path"], *[c["path"] for c in inv["cases"]]]
    stdout, stderr = out / "run.jsonl", out / "run.stderr"
    with stdout.open("xb") as so, stderr.open("xb") as se:
        process = subprocess.run(argv, stdout=so, stderr=se, check=False)
    receipt = {"inventory_sha256": digest(args.inventory), "artifacts": artifacts,
               "run": {"argv": argv, "exit_code": process.returncode,
                       "stdout_path": str(stdout), "stdout_sha256": digest(stdout),
                       "stderr_path": str(stderr), "stderr_sha256": digest(stderr)}}
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    for item in (inv["features"], inv["gas"], *inv["cases"], *artifacts.values()):
        if digest(item["path"]) != item["sha256"]:
            raise ValueError("input or artifact changed during run: " + item["path"])
    if process.returncode:
        raise SystemExit(f"derived-profile process failed: {process.returncode}")


if __name__ == "__main__":
    main()
