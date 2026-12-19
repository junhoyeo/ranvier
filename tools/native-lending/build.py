#!/usr/bin/env python3
"""Build the private native-lending Move packages for the local VM only.

The script writes complete, relocatable publish artifacts; it never submits a
transaction to an RPC endpoint.  Aave's large packages are published by the
Rust runner through Aptos' ``large_packages`` staging module.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
DEFAULT = ROOT / "target" / "native-lending-packages"


def compiled_name(package: Path) -> str:
    return tomllib.loads((package / "Move.toml").read_text())["package"]["name"]


def save_package(
    package: Path,
    destination: Path,
    aptos: str,
    offline: bool,
    named: str | None = None,
) -> None:
    command = [
        aptos,
        "move",
        "compile",
        "--save-metadata",
        "--package-dir",
        str(package),
    ]
    if offline:
        command.append("--skip-fetch-latest-git-deps")
    if named:
        command += ["--named-addresses", named]
    subprocess.run(command, cwd=ROOT, check=True)
    output = package / "build" / compiled_name(package)
    destination.mkdir(parents=True, exist_ok=True)
    shutil.copy2(output / "package-metadata.bcs", destination / "package-metadata.bcs")
    shutil.copytree(output / "bytecode_modules", destination / "bytecode_modules")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aptos", default=os.environ.get("APTOS_CLI", "aptos"))
    parser.add_argument("--upstream", type=Path)
    parser.add_argument("--output", type=Path, default=DEFAULT)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    if "7.11.1" not in subprocess.check_output([args.aptos, "--version"], text=True):
        raise SystemExit("native lending requires Aptos CLI 7.11.1")
    upstream = args.upstream or next(
        (Path.home() / ".cargo/git/checkouts").glob("aptos-core-*/e33e3c1"), None
    )
    if (
        not upstream
        or subprocess.check_output(
            ["git", "-C", str(upstream), "rev-parse", "HEAD"], text=True
        ).strip()
        != PIN
    ):
        raise SystemExit(
            "pass --upstream for Aptos e33e3c1b9e8c4780b488df66fed58ee990de8b16"
        )
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    source = (
        upstream / "aptos-move/framework/aptos-experimental/sources/large_packages.move"
    )
    named = "aave_config=0x42,aave_math=0x43,aave_acl=0x44,aave_oracle=0x45,data_feeds=0x46,platform=0x47,aave_pool=0x48,aave_mock_underlyings=0x49,native_lending=0x50"
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        staging = Path(temporary) / "staging"
        subprocess.run(
            [
                sys.executable,
                ROOT / "tools/generate_publish_size_fixture.py",
                staging,
                "--staging-source",
                source,
            ],
            check=True,
        )
        fresh = Path(temporary) / "artifacts"
        save_package(staging, fresh / "staging", args.aptos, args.offline)
        packages = [
            ("aave-config", ROOT / "move-vendor/aave/aave-config"),
            ("aave-math", ROOT / "move-vendor/aave/aave-math"),
            ("aave-acl", ROOT / "move-vendor/aave/aave-acl"),
            ("local-feeds", ROOT / "move-vendor/aave/local-feeds"),
            ("aave-oracle", ROOT / "move-vendor/aave/aave-oracle"),
            ("aave-pool", ROOT / "move-vendor/aave/aave-pool"),
            ("aave-mock-underlyings", ROOT / "move-vendor/aave/aave-mock-underlyings"),
            ("native-lending", ROOT / "move-profiles/native-lending"),
        ]
        for name, package in packages:
            save_package(package, fresh / name, args.aptos, args.offline, named)
        for child in fresh.iterdir():
            dest = output / child.name
            if dest.exists():
                shutil.rmtree(dest)
            child.rename(dest)


if __name__ == "__main__":
    main()
