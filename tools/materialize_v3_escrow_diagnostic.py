#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare a zero-reserve local diagnostic, never a funded genesis."""
import argparse
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--upstream", type=Path, required=True)
parser.add_argument("--out", type=Path, required=True)
args = parser.parse_args()
subprocess.run([sys.executable, str(root / "tools/materialize_v3_storage_escrow.py"),
                "--upstream", str(args.upstream.resolve()), "--out", str(args.out.resolve())], check=True)
subprocess.run(["git", "apply", "--unidiff-zero", "--no-index", str(root / "move-profiles/taocoin-v3-escrow-diagnostic/zero-bootstrap.patch")],
               cwd=args.out.resolve() / "aptos-move/framework", check=True)
print("SECONDARY-HOLDER DIAGNOSTIC ONLY: not a production selector or funded profile")
