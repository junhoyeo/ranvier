#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Batched settlement prototype supervisor (local only).

Runs the host-side prototype end to end for batch sizes 1, 10 and 100:
fixture generation (with one deliberate mid-batch kept abort at index N/2 for
N >= 10), sparse witness capture with full-state equivalence and negative
controls, and the integration test against the captured witness. Prints a JSON
report; every step fails closed. No prover, key material handling beyond the
local fixture keys, or network is involved.
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

CRATE = Path(__file__).resolve().parents[2] / "crates" / "ranvier-aptos-executor"
GENESIS = Path("/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/delayed-field-boot/parent.bcs")
FRAMEWORK = Path("/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/private-withdraw-probe-dec3/aptos-move/framework")
SENDER_KEY = Path("/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/private-withdraw-probe-dec3/sender.key")
SPONSOR_KEY = Path("/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/private-withdraw-probe-dec3/sponsor.key")


def run(cmd, cwd=None, env=None, log=None):
    started = time.monotonic()
    result = subprocess.run(
        cmd, cwd=cwd, env=env, capture_output=True, text=True
    )
    if log is not None and result.stdout:
        Path(log).write_text(result.stdout)
    if result.returncode != 0:
        sys.stderr.write(result.stdout[-4000:])
        sys.stderr.write(result.stderr[-4000:])
        raise SystemExit(f"step failed ({result.returncode}): {' '.join(map(str, cmd))}")
    return result.stdout, time.monotonic() - started


def main():
    out_root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("batch-evidence")
    if out_root.exists():
        raise SystemExit(f"refusing to overwrite {out_root}")
    out_root.mkdir(parents=True)
    cargo_env = os.environ.copy()
    cargo_env.update({"CARGO_BUILD_JOBS": "3"})
    # The package must sit inside the framework copy; the copy is private to
    # this run and deleted with the evidence directory.
    framework_copy = out_root / "framework"
    subprocess.run(["cp", "-R", str(FRAMEWORK), str(framework_copy)], check=True)
    package = framework_copy / "batch-pkg"
    reports = []
    for count, abort_index, withdraw in [(1, -1, 0), (10, 5, 1), (100, 50, 0)]:
        batch_dir = out_root / f"batch-{count}"
        stdout, elapsed = run(
            [
                "cargo", "+1.90.0", "run", "--example", "chain184_batch_fixture", "--",
                str(GENESIS), str(framework_copy), str(package),
                str(SENDER_KEY), str(SPONSOR_KEY), str(batch_dir),
                str(count), str(abort_index), str(withdraw),
            ],
            cwd=CRATE,
            env=cargo_env,
        )
        fixture = json.loads(stdout)
        stdout, replay_secs = run(
            [
                "cargo", "+1.90.0", "run", "--example", "chain184_batch_replay", "--",
                str(batch_dir / "parent.bcs"),
                str(batch_dir / "transactions.bcs"),
                str(batch_dir / "outputs.bcs"),
                str(batch_dir / "poststate.bcs"),
                str(batch_dir / "witness.bcs"),
            ],
            cwd=CRATE,
            env=cargo_env,
        )
        replay = json.loads(stdout)
        reports.append(
            {
                "count": count,
                "abort_index": abort_index,
                "withdraw": withdraw,
                "generator_seconds": round(elapsed, 3),
                "fixture": fixture,
                "replay": replay,
            }
        )
        print(json.dumps(reports[-1], indent=2))
    # Integration test against the mid-batch-abort fixture.
    test_env = cargo_env.copy()
    test_env["RANVIER_CHAIN184_BATCH_DIR"] = str(out_root / "batch-10")
    run(["cargo", "+1.90.0", "test", "--test", "chain184_batch", "--", "--nocapture"], cwd=CRATE, env=test_env)
    summary = {
        "diagnostic_only": True,
        "batches": reports,
        "test_fixture": str(out_root / "batch-10"),
    }
    (out_root / "report.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary["batches"][2]["replay"], indent=2))


if __name__ == "__main__":
    main()
