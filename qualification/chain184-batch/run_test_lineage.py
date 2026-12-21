#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reproduce both host-only chain-184 replays from a pinned local framework."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
EXECUTOR = ROOT / "crates/ranvier-aptos-executor"
FEATURE = "local-batch-fixtures"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("framework", type=Path, help="directory containing aptos-framework")
    parser.add_argument("out", type=Path, help="new directory outside the repository")
    args = parser.parse_args()
    out = args.out.resolve()
    bundle = args.bundle.resolve(strict=True)
    source = args.framework.resolve(strict=True)
    if out.is_relative_to(ROOT) or out.is_relative_to(source):
        parser.error("use a fresh output directory outside the repository and framework")
    out.mkdir(mode=0o700, parents=True)
    framework = out / "framework"
    shutil.copytree(source, framework, ignore=shutil.ignore_patterns("build", "batch-pkg"))
    genesis = out / "genesis"
    ordinary = out / "ordinary"
    prepared = out / "prepared"
    candidate = out / "candidate.bcs"
    env = dict(os.environ, RANVIER_CHAIN184_TESTLINEAGE="1",
               RANVIER_TESTLINEAGE_SEED=bytes(range(32)).hex(),
               RANVIER_CHAIN184_BATCH_DIR=str(ordinary))

    def run(name, *arguments):
        result = subprocess.run(
            ["cargo", "run", "--quiet", "--locked", "--features", FEATURE,
             "--example", "chain184_" + name, "--", *map(str, arguments)],
            cwd=EXECUTOR, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        (out / (name + ".log")).write_text(result.stdout)
        (out / (name + ".stderr")).write_text(result.stderr)
        if result.returncode:
            raise RuntimeError(f"{name} failed, see {out}/{name}.stderr")
        return result.stdout

    def replay(name, directory, rows, root):
        report = json.loads(run(name, *(directory / (key + ".bcs") for key in
                           ("parent", "transactions", "outputs", "poststate", "witness"))))
        control = report["pruning_control"]
        if control != dict(injected_surplus_rows=3, prune_rounds=1, pruned_rows=3,
                           converged_rows=rows) or report["witness_rows"] != rows:
            raise RuntimeError(f"{name} unexpected pruning result {control}")
        if report["post_root"] != root:
            raise RuntimeError(f"{name} post root changed")
        for key in ("outputs", "witness"):
            digest = hashlib.sha3_256((directory / (key + ".bcs")).read_bytes()).hexdigest()
            if digest != report[key + "_sha3"]:
                raise RuntimeError(f"{name} {key} digest mismatch")
        return report

    run("strict_zero_genesis", bundle, genesis)
    parent = genesis / "parent.bcs"
    run("batch_fixture", parent, framework, framework / "batch-pkg",
        "auto", "auto", ordinary, 10, 5, 1)
    first = replay("batch_replay", ordinary, 71,
                   "042b32c33dc60e9f343254a0809a9924cbd3557aae8e04081a27201223ec92e5")
    run("prepared_genesis", parent, ordinary / "parent.bcs", candidate)
    run("prepared_batch_fixture", candidate, out / "deposit-input.bcs",
        ordinary / "setup-transactions.bcs", ordinary / "owner.key", ordinary / "payer.key",
        prepared, 1, -1, 1, 2_000_000_000)
    second = replay("prepared_batch_replay", prepared, 63,
                    "1f7831aceca9bca6c4c04bb6a60dce1a67a7ba78cae8d199934b7c582fb2ec3d")
    result = subprocess.run(
        ["cargo", "test", "--locked", "--features", FEATURE, "--test", "chain184_batch",
         "--", "--nocapture"], cwd=EXECUTOR, env=env, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    (out / "integration.log").write_text(result.stdout)
    if result.returncode or "skipping:" in result.stdout or "1 passed; 0 failed" not in result.stdout:
        raise RuntimeError(f"ordinary integration test failed or skipped, see {out}/integration.log")
    report = {"diagnostic_only": True, "ordinary": first, "prepared": second}
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(out / "report.json")


if __name__ == "__main__":
    main()
