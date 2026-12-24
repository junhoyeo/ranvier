#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the isolated recorder, commit and scoped-call controls (including the real-fixture test)."""
import argparse
import json
import os
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path, help="disposable prepare.py output")
    parser.add_argument("fixture", type=Path, help="output of the uninstrumented fixture generator")
    args = parser.parse_args()
    stage = args.stage.resolve(strict=True)
    fixture = args.fixture.resolve(strict=True)
    tool = stage / "qualification/publication-evidence"
    root = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], cwd=stage, text=True).strip())
    remotes = subprocess.check_output(["git", "remote"], cwd=stage, text=True).strip()
    branch = subprocess.run(["git", "symbolic-ref", "-q", "HEAD"], cwd=stage, stdout=subprocess.DEVNULL)
    if root.resolve() != stage or remotes or branch.returncode != 1:
        parser.error("tests may resolve their alternate lock only in the detached, no-remote diagnostic clone")
    record = stage / "build/publication-evidence/diagnostic.json"
    if not record.is_file() or json.loads(record.read_text())["vm"] != (tool / "diagnostic-vm.sha3").read_bytes().hex():
        parser.error("use a prepared diagnostic stage, not a canonical checkout")
    if (fixture / "pin.bcs").read_bytes() != (tool / "fixture-pin.bcs").read_bytes():
        parser.error("fixture pin mismatch")
    env = {**os.environ, "RANVIER_PUBLICATION_FIXTURE": str(fixture)}
    host = stage / "tools/v3-integration-native/Cargo.toml"
    subprocess.run(["cargo", "test", "--locked", "--offline", "--manifest-path", host,
                    "--bin", "publication-replay", "recorder_controls::"], cwd=stage, env=env, check=True)

    # The standalone executor's dev graph normally resolves upstream aptos-vm.
    # Resolve *its own* alternate lock only in the disposable checkout. The
    # untouched host and RV64 replay locks do not include these dev dependencies.
    # `cargo tree` resolves for this machine only. `cargo metadata` would also need the crates of every other platform.
    executor = stage / "crates/ranvier-aptos-executor"
    override = 'patch."https://github.com/aptos-labs/aptos-core".aptos-vm.path=' + json.dumps(str(stage / ".v3-guest/aptos-vm"))
    flags = ["--offline", "--config", override, "--features", "v3-escrow-vm"]
    subprocess.run(["cargo", "tree", *flags], cwd=executor,
                   env=env, check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["cargo", "test", "--locked", *flags, "--lib", "publication_evidence::",
                    "--", "--include-ignored", "--test-threads=1"], cwd=executor, env=env, check=True)


if __name__ == "__main__":
    main()
