#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare the test-only block-executor workspace; never overwrite a stage."""
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
OUTPUT = ROOT / ".precommit-order-test"


def main():
    if OUTPUT.exists():
        raise SystemExit(f"output already exists: {OUTPUT}")
    if not (ROOT / ".chain184-guest" / "aptos-vm" / "Cargo.toml").is_file():
        raise SystemExit("prepare the verified .chain184-guest overlays first")
    OUTPUT.mkdir()
    shutil.copytree(ROOT / "patches/aptos-block-executor-verify-once", OUTPUT / "block")
    shutil.copyfile(HERE / "Cargo.toml", OUTPUT / "Cargo.toml")
    shutil.copyfile(HERE / "Cargo.lock", OUTPUT / "Cargo.lock")
    (OUTPUT / ".cargo").mkdir()
    shutil.copyfile(HERE / "config.toml", OUTPUT / ".cargo/config.toml")
    print(f"prepared test-only workspace: {OUTPUT}")


if __name__ == "__main__":
    main()
