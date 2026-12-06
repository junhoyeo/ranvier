#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compile relocated local AMM packages with the explicitly pinned lab compiler."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

COMPILER_SHA256 = "d1455419676e22e8df3a13021f56f774f5abf40cad6642892f8d322449ed1ba1"
PACKAGES = {
    "assets": "RanvierDefiLocal",
    "clmm": "RanvierCLMM",
    "staging": "Staging",
    "fixture": "CLMMRollbackFixture",
    "upgrade": "RanvierCLMM",
    "incompatible": "RanvierCLMM",
}

def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("source_root", type=Path)
parser.add_argument("compiler", type=Path, help="absolute path to the pinned 7.11.1 lab compiler")
args = parser.parse_args()
if not args.compiler.is_absolute():
    parser.error("compiler path must be absolute")
compiler = args.compiler.resolve(strict=True)
root = args.source_root.resolve(strict=True)
if sha256(compiler) != COMPILER_SHA256:
    raise SystemExit("unexpected Aptos compiler SHA-256")
version = subprocess.run([str(compiler), "--version"], check=True, capture_output=True, text=True).stdout.strip()
if version != "aptos 7.11.1":
    raise SystemExit(f"unexpected Aptos compiler version: {version}")
if (root / "compiler.json").exists():
    raise SystemExit("compiler provenance already exists")
files = {}
for package, name in PACKAGES.items():
    package_dir = root / package
    if (package_dir / "build").exists():
        raise SystemExit(f"build directory already exists: {package_dir}")
    subprocess.run([str(compiler), "move", "compile", "--package-dir", str(package_dir),
                    "--skip-fetch-latest-git-deps", "--save-metadata"], check=True)
    if sha256(compiler) != COMPILER_SHA256:
        raise SystemExit("compiler changed during compilation")
    build = package_dir / "build" / name
    artifacts = [build / "package-metadata.bcs", *sorted((build / "bytecode_modules").glob("*.mv"))]
    if len(artifacts) < 2:
        raise SystemExit(f"missing compiled modules: {build}")
    for artifact in artifacts:
        files[str(artifact.relative_to(root))] = sha256(artifact)
record = {"compiler": str(compiler), "version": version, "compiler_sha256": COMPILER_SHA256, "artifacts_sha256": files}
with (root / "compiler.json").open("x") as f:
    json.dump(record, f, indent=2, sort_keys=True)
    f.write("\n")
