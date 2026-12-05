#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate a synthetic multi-module package for the local publish probe."""
import argparse
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("directory", type=Path, help="new output directory")
parser.add_argument("--staging-source", type=Path, help="pinned aptos-experimental large_packages.move; generate relocated staging package instead")
args = parser.parse_args()
args.directory.mkdir()
sources = args.directory / "sources"
sources.mkdir()
manifest = (Path(__file__).resolve().parents[1] / "move/Move.toml").read_text().replace('name = "Ranvier"', 'name = "PublishProfile"')
if args.staging_source:
    manifest = manifest.replace('name = "PublishProfile"', 'name = "Staging"').replace('ranvier = "0xa11ce"', 'aptos_experimental = "0xcafe"')
    (sources / 'large_packages.move').write_text(args.staging_source.read_text())
else:
    for module in range(40):
        functions = "".join(
            f"public fun f{function}(x: u64): u64 {{ x + {module * 80 + function} }}\n"
            for function in range(80)
        )
        (sources / f"m{module}.move").write_text(
            f"module ranvier::m{module} {{\n{functions}}}\n"
        )
(args.directory / 'Move.toml').write_text(manifest)
