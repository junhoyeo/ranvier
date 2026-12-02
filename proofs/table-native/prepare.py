#!/usr/bin/env python3
"""Materialize the pinned Aptos table factory and its native interface dependencies."""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
if len(sys.argv) != 2:
    sys.exit("usage: python3 prepare.py /path/to/aptos-core")
subprocess.run([sys.executable, HERE.parent / "signer-native-factory/prepare.py", sys.argv[1]], check=True)
source = subprocess.check_output(["git", "-C", sys.argv[1], "show", f"{PIN}:aptos-move/framework/table-natives/src/lib.rs"])
out = HERE / "src/upstream/lib.rs"
if out.exists():
    if out.read_bytes() != source:
        sys.exit(f"refusing to replace changed file: {out}")
else:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(source)
