#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Batch guest cycle profiler (local only).

Profiles the chain184 batch-draft guest ELF at batch sizes 1, 10 and 100 with
the existing ranvier-cycle-profile binary (no prover, no network, no key).
Writes a JSON table of total steps, per-tx steps and wall time.
"""
import json
import subprocess
import sys
import time
from pathlib import Path

PROFILER = Path(
    "/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/"
    "cycle-profile-ci8i1r27/target/release/ranvier-cycle-profile"
)


def profile(elf: Path, evidence: Path, count: int):
    batch = evidence / f"batch-{count}"
    args = [
        str(PROFILER),
        str(elf),
        str(batch / "witness.bcs"),
        str(batch / "transactions.bcs"),
        str(batch / "pins.bcs"),
    ]
    started = time.monotonic()
    result = subprocess.run(args, capture_output=True, text=True)
    elapsed = time.monotonic() - started
    if result.returncode != 0:
        sys.stderr.write(result.stderr[-4000:])
        raise SystemExit(f"profile failed for count={count}")
    line = result.stderr.strip().splitlines()[-1]
    fields = {}
    for item in line.split():
        key, _, value = item.partition("=")
        fields[key] = value
    steps = int(fields["global_clk"])
    return {
        "count": count,
        "steps": steps,
        "steps_per_tx": steps // count,
        "public_bytes": int(fields.get("public_bytes", "0")),
        "elapsed_s": round(elapsed, 3),
        "exit": int(fields["exit"]),
    }


def main():
    elf = Path(sys.argv[1])
    evidence = Path(sys.argv[2])
    rows = [profile(elf, evidence, count) for count in (1, 10, 100)]
    reference = {"count": 2, "steps": 733_886_426, "steps_per_tx": 366_943_213,
                 "note": "retained 2-tx payment window (ELF def686d0, profile ci8i1r27)"}
    report = {
        "diagnostic_only": True,
        "guest": str(elf),
        "reference": reference,
        "batches": rows,
    }
    out = evidence / "cycle-profile.json"
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
