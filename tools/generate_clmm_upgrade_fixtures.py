#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Create two separate CLMM upgrade source packages for local acceptance."""
import argparse
import shutil
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("destination", type=Path, help="new directory")
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
source = root / "move-packages/ranvier-clmm"
args.destination.mkdir()
for name, function in (("compatible", "version"), ("incompatible", "different_version")):
    dest = args.destination / name
    shutil.copytree(source, dest, ignore=shutil.ignore_patterns("build", ".git"))
    manifest = dest / "Move.toml"
    manifest.write_text(manifest.read_text().split("\n[dev-dependencies]", 1)[0] + "\n")
    (dest / "sources/upgrade_probe.move").write_text(
        "// SPDX-License-Identifier: AGPL-3.0-or-later\n"
        "module flowx_clmm::upgrade_probe {\n"
        f"    public fun {function}(): u64 {{ 2 }}\n"
        "}\n"
    )
