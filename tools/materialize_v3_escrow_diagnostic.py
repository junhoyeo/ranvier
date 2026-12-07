#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare a zero-reserve local diagnostic, never a funded genesis."""
import argparse
import hashlib
import json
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
framework = args.out.resolve() / "aptos-move/framework"
files = sorted(p for p in framework.rglob("*") if p.is_file() and (p.suffix == ".move" or p.name == "Move.toml"))
final_sources = {str(p.relative_to(framework)): hashlib.sha3_256(p.read_bytes()).hexdigest() for p in files}
manifest = args.out.resolve() / "v3-secondary-diagnostic-final-source-sha3.json"
manifest.write_text(json.dumps(final_sources, indent=2) + "\n")
print("Post-bootstrap final source manifest:", manifest)
print("SECONDARY-HOLDER DIAGNOSTIC ONLY: not a production selector or funded profile")
