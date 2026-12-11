#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Materialize, compile and build a new zero genesis without stale build trees."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--upstream", type=Path, required=True)
    p.add_argument("--aptos", type=Path, required=True)
    p.add_argument("--genesis-builder", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    source = args.output / "sources"
    stages = []
    def run(label, command):
        with (args.output / (label + ".log")).open("x") as log:
            result = subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
        stages.append({"stage": label, "command": [str(x) for x in command], "exit_code": result.returncode})
        (args.output / "stages.json").write_text(json.dumps(stages, indent=2) + "\n")
        print(label, result.returncode, flush=True)
        if result.returncode:
            raise SystemExit(result.returncode)
    run("materialize", ["python3", "tools/materialize_v3_integration.py", "--upstream", args.upstream, "--out", source])
    for name in ["move-stdlib", "aptos-stdlib", "aptos-framework", "aptos-token", "aptos-token-objects", "aptos-experimental", "exit-recipient"]:
        package = source / name if name == "exit-recipient" else source / "aptos-move/framework" / name
        run("compile-" + name, [args.aptos, "move", "compile", "--package-dir", package,
            "--skip-fetch-latest-git-deps", "--save-metadata"])
    run("genesis", [args.genesis_builder, source, args.output / "genesis"])
    artifacts = {}
    for file in sorted(args.output.rglob("*")):
        if file.is_file() and (file.suffix in (".bcs", ".mv") or file.name == "provenance.json"):
            artifacts[file.relative_to(args.output).as_posix()] = hashlib.sha256(file.read_bytes()).hexdigest()
    (args.output / "artifact-sha256.json").write_text(json.dumps(artifacts, indent=2) + "\n")


if __name__ == "__main__":
    main()
