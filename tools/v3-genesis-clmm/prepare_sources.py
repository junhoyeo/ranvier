#!/usr/bin/env python3
"""Materialize local CLMM sources for a synthetic publisher, without building."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil

HERE = Path(__file__).resolve().parent
FRAMEWORK_MANIFEST_SHA256 = "66265e74d076ec20356c7b457946ce47b64c65fcc24f02d0da20c337fdd8d793"
PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def replace_once(path, old, new):
    content = path.read_text()
    if content.count(old) != 1:
        raise ValueError(f"expected one matching entry in {path}: {old}")
    path.write_text(content.replace(old, new))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("framework_source", type=Path, help="retained materialized-source directory")
    parser.add_argument("publisher", help="local test publisher's 32-byte address as hex")
    parser.add_argument("output", type=Path, help="new output directory; must not exist")
    parser.add_argument("--staging-source", type=Path, help="pinned upstream large_packages.move")
    args = parser.parse_args()
    if not re.fullmatch(r"(?:0x)?[0-9a-fA-F]{64}", args.publisher):
        parser.error("publisher must be exactly 32 bytes of hex")
    publisher = "0x" + args.publisher.removeprefix("0x").lower()
    source = args.framework_source.resolve(strict=True)
    manifest_path = source / "sha256-manifest.json"
    if sha256(manifest_path) != FRAMEWORK_MANIFEST_SHA256:
        raise ValueError("unexpected framework source manifest")
    manifest = json.loads(manifest_path.read_text())
    for name, expected in manifest.items():
        path = (source / name).resolve(strict=True)
        if not path.is_relative_to(source) or sha256(path) != expected:
            raise ValueError(f"framework source mismatch: {name}")
    fixtures = json.loads((HERE / "source-sha256.json").read_text())
    for name, hashes in fixtures.items():
        if sha256(HERE / name) != hashes["draft_sha256"]:
            raise ValueError(f"fixture source mismatch: {name}")
    if args.staging_source and sha256(args.staging_source) != "442da1dbe4c71c641501afdc34fb295785279e15795eeb8bb0e2a9d01d2fdfae":
        raise ValueError("unexpected staging source")
    output = args.output.absolute()
    output.mkdir(mode=0o700)
    for directory in ("move-packages", "move-profiles"):
        shutil.copytree(HERE / directory, output / directory)
    files = {
        "flowx_clmm": output / "move-packages/ranvier-clmm/Move.toml",
        "defi_local": output / "move-profiles/defi-local/Move.toml",
        "rollback_fixture": output / "move-profiles/clmm-rollback-fixture/Move.toml",
    }
    for name, path in files.items():
        replace_once(path, f'{name} = "_"', f'{name} = "{publisher}"')
    framework = source / "aptos-move/framework"
    for path in (files["flowx_clmm"], files["defi_local"]):
        content = path.read_text()
        for package, folder in (("AptosFramework", "aptos-framework"),
                                ("AptosStdlib", "aptos-stdlib"),
                                ("MoveStdlib", "move-stdlib")):
            old = f'{package} = {{ git = "https://github.com/aptos-labs/aptos-core.git", subdir = "aptos-move/framework/{folder}", rev = "{PIN}" }}'
            if old in content:
                local = json.dumps(str(framework / folder))
                local_name = {"AptosFramework": "RanvierFramework", "AptosStdlib": "RanvierStdlib"}.get(package, package)
                content = content.replace(old, f'{local_name} = {{ local = {local} }}')
        if 'github.com/aptos-labs/aptos-core.git' in content:
            raise ValueError(f"unconverted framework dependency in {path}")
        path.write_text(content)
    if args.staging_source:
        staging = output / "move-profiles/staging"
        (staging / "sources").mkdir(parents=True)
        shutil.copyfile(args.staging_source, staging / "sources/large_packages.move")
        framework_path = json.dumps(str(framework / "aptos-framework"))
        (staging / "Move.toml").write_text(
            '[package]\nname = "LocalStaging"\nversion = "0.1.0"\n\n'
            f'[addresses]\naptos_experimental = "{publisher}"\n\n'
            f'[dependencies]\nRanvierFramework = {{ local = {framework_path} }}\n'
        )
    print(f"Prepared source only at {output}; no compilation or execution performed")


if __name__ == "__main__":
    main()
