#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compile the generated AMM lab packages with the pinned Aptos CLI, offline.

The compiler is checked by SHA-256 and version before the first package and
after each one. The pinned framework checkout must already be in the Move
cache, because no network access is attempted (`--skip-fetch-latest-git-deps`).
`compiler.json` records the compiler pin and the SHA-256 of each compiled
artifact. It records no local path.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

COMPILER_SHA256 = "d1455419676e22e8df3a13021f56f774f5abf40cad6642892f8d322449ed1ba1"
COMPILER_VERSION = "aptos 7.11.1"
FRAMEWORK_URL = "https://github.com/aptos-labs/aptos-core.git"
FRAMEWORK_REV = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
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


def framework_cache():
    move_home = Path(os.environ.get("MOVE_HOME") or Path.home() / ".move")
    return move_home / f"{re.sub(r'[^A-Za-z0-9-]', '_', FRAMEWORK_URL)}_{FRAMEWORK_REV}"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("source_root", type=Path, help="directory produced by generate_sources.py")
    parser.add_argument("compiler", type=Path, help="the pinned Aptos 7.11.1 CLI")
    args = parser.parse_args()
    compiler = args.compiler.resolve(strict=True)
    root = args.source_root.resolve(strict=True)
    if sha256(compiler) != COMPILER_SHA256:
        raise SystemExit("unexpected Aptos compiler SHA-256")
    version = subprocess.run([str(compiler), "--version"], check=True, capture_output=True, text=True).stdout.strip()
    if version != COMPILER_VERSION:
        raise SystemExit(f"unexpected Aptos compiler version: {version}")
    cache = framework_cache()
    head = subprocess.run(["git", "-C", str(cache), "rev-parse", "HEAD"], capture_output=True, text=True)
    if head.returncode != 0 or head.stdout.strip() != FRAMEWORK_REV:
        raise SystemExit(f"pinned framework checkout {FRAMEWORK_REV} is not in {cache}")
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
            files[artifact.relative_to(root).as_posix()] = sha256(artifact)
    record = {"version": version, "compiler_sha256": COMPILER_SHA256, "artifacts_sha256": files}
    with (root / "compiler.json").open("x") as f:
        json.dump(record, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"compiled {len(PACKAGES)} packages, {len(files)} artifacts; {root / 'compiler.json'}")


if __name__ == "__main__":
    main()
