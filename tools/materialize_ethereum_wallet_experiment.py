#!/usr/bin/env python3
"""Materialize the local Ethereum-wallet experiment on the combined TaoCoin framework."""
import argparse
from pathlib import Path
import shutil
import subprocess
import materialize_taocoin_framework as baseline

PROFILE = baseline.ROOT / "move-profiles/taocoin-ethereum-wallet-experiment"

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--upstream", type=Path, required=True)
parser.add_argument("--out", type=Path, required=True)
args = parser.parse_args()
out = args.out.resolve()
baseline.materialize(args.upstream.resolve(), out)
baseline.verify(out, "source-sha3.json")
framework = out / baseline.FRAMEWORK
for patch in (baseline.ROOT / "move-profiles/taocoin-combined-experiment/combined.patch",
              PROFILE / "ethereum-wallet.patch"):
    subprocess.run(["git", "apply", "--no-index", str(patch)], cwd=framework, check=True)
shutil.copyfile(PROFILE / "sources/eip712_account.move",
                framework / "aptos-framework/sources/account/eip712_account.move")
print("LOCAL NON-REDEEMABLE EXPERIMENT: unaudited authenticator, no guest admission, no funds")
