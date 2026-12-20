#!/usr/bin/env python3
"""Build the isolated local LP profile without writing to any protected package."""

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
DEFAULT = ROOT / "target/native-liquidity-packages"


def compile_package(package, dest, args):
    cmd = [
        args.aptos,
        "move",
        "compile",
        "--save-metadata",
        "--package-dir",
        str(package),
    ]
    if args.offline:
        cmd.append("--skip-fetch-latest-git-deps")
    subprocess.run(cmd, check=True, cwd=ROOT)
    name = tomllib.loads((package / "Move.toml").read_text())["package"]["name"]
    build = package / "build" / name
    dest.mkdir(parents=True)
    shutil.copy2(build / "package-metadata.bcs", dest)
    modules = dest / "bytecode_modules"
    modules.mkdir()
    for module in (build / "bytecode_modules").glob("*.mv"):
        shutil.copy2(module, modules)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aptos", default=os.environ.get("APTOS_CLI", "aptos"))
    parser.add_argument("--upstream", type=Path)
    parser.add_argument("--output", type=Path, default=DEFAULT)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    if "7.11.1" not in subprocess.check_output([args.aptos, "--version"], text=True):
        raise SystemExit("native liquidity requires Aptos CLI 7.11.1")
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
        raise SystemExit(f"pass --upstream for Aptos {PIN}")
    output = args.output.resolve()
    for protected in (ROOT / "move-packages", ROOT / "move-profiles"):
        if output.is_relative_to(protected.resolve()):
            raise SystemExit(
                "Choose a dedicated build output outside Move source trees"
            )
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as temp:
        work = Path(temp)
        staging = work / "staging"
        source = (
            upstream
            / "aptos-move/framework/aptos-experimental/sources/large_packages.move"
        )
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
        clmm = work / "move-packages/ranvier-clmm"
        profile = work / "move-profiles/native-liquidity"
        for package in (clmm, profile):
            src = ROOT / package.relative_to(work)
            shutil.copytree(src / "sources", package / "sources")
            manifest = (src / "Move.toml").read_text().split("[dev-dependencies]")[0]
            (package / "Move.toml").write_text(manifest)
        # Only append read-only helper functions in this private build tree.
        for name in ("pool", "position_accounting"):
            path = clmm / "sources" / f"{name}.move"
            body = path.read_text().rstrip()
            if not body.endswith("}"):
                raise ValueError(f"not a Move module: {name}")
            extra = ROOT / "move-profiles/native-liquidity/views" / f"{name}.moveinc"
            path.write_text(body[:-1] + "\n" + extra.read_text() + "}\n")
        fresh = work / "artifacts"
        for package in (staging, clmm, profile):
            compile_package(package, fresh / package.name, args)
        for child in fresh.iterdir():
            dest = output / child.name
            if dest.exists():
                if dest.is_symlink() or {item.name for item in dest.iterdir()} != {
                    "package-metadata.bcs",
                    "bytecode_modules",
                }:
                    raise SystemExit(f"Refusing to replace unrelated directory: {dest}")
                shutil.rmtree(dest)
            child.rename(dest)


if __name__ == "__main__":
    main()
