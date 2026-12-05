#!/usr/bin/env python3
"""Materialize an unqualified reserved-signer-removal experiment."""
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
for patch in ("taocoin-zero-candidate/genesis.patch", "taocoin-immutable-candidate/reserved-signers.patch", "taocoin-immutable-candidate/publication.patch"):
    subprocess.run(["git", "apply", "--no-index", str(baseline.ROOT / "move-profiles" / patch)],
                   cwd=out / baseline.FRAMEWORK, check=True)
print("UNQUALIFIED experiment; not admitted for funding")
