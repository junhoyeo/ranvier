#!/usr/bin/env python3
"""Materialize the local non-redeemable combined-genesis experiment."""
import argparse
from pathlib import Path
import subprocess
import materialize_taocoin_framework as baseline

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--upstream", type=Path, required=True)
parser.add_argument("--out", type=Path, required=True)
args = parser.parse_args()
out = args.out.resolve()
baseline.materialize(args.upstream.resolve(), out)
baseline.verify(out, "source-sha3.json")
patch = baseline.ROOT / "move-profiles/taocoin-combined-experiment/combined.patch"
subprocess.run(["git", "apply", "--no-index", str(patch)], cwd=out / baseline.FRAMEWORK, check=True)
print("LOCAL NON-REDEEMABLE EXPERIMENT: no proof, finality or funded activation")
