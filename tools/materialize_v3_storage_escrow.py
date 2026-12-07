#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Materialize the unqualified v3 storage-escrow framework overlay."""
import argparse
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--upstream", type=Path, required=True)
parser.add_argument("--out", type=Path, required=True)
args = parser.parse_args()
subprocess.run(
    [sys.executable, str(root / "tools/materialize_chain184_v3.py"),
     "--upstream", str(args.upstream.resolve()), "--out", str(args.out.resolve())],
    check=True,
)
for patch in ("escrow.patch", "secondary.patch", "governance-hardening.patch"):
    subprocess.run(
        ["git", "apply", "--no-index", str(root / "move-profiles/taocoin-v3-storage-escrow" / patch)],
        cwd=args.out.resolve() / "aptos-move/framework", check=True,
    )
print("UNQUALIFIED ESCROW DRAFT: no bootstrap, native ABI integration, or funded activation")
