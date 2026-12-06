#!/usr/bin/env python3
"""Prepare an inert Aptos VM draft from the pinned Git tree, without touching Cargo home."""
import hashlib
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REV = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
ROOT_SHA256 = "1fc2c2658c9007e77bda301505353c455c2f43e707b1b3c2d2817197ce8b809e"
HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: prepare.py <pinned aptos checkout> <new output directory>")
    checkout, out = map(lambda s: Path(s).resolve(), sys.argv[1:])
    if out.exists():
        raise SystemExit("output directory already exists")
    head = subprocess.run(["git", "-C", str(checkout), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    if head != REV:
        raise SystemExit(f"checkout is {head}, expected {REV}")
    out.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        tar = root / "source.tar"
        subprocess.run(["git", "-C", str(checkout), "archive", "--format=tar", f"--output={tar}", REV, "Cargo.toml", "aptos-move/aptos-vm"], check=True)
        with tarfile.open(tar) as archive:
            archive.extractall(root, filter="data")
        if hashlib.sha256((root / "Cargo.toml").read_bytes()).hexdigest() != ROOT_SHA256:
            raise SystemExit("pinned workspace manifest digest mismatch")
        src = root / "aptos-move/aptos-vm"
        resolver = REPO / "proofs/signed-transition-check/host-partition/resolve-workspace-inheritance.py"
        subprocess.run([sys.executable, str(resolver), str(root), str(src)], check=True)
        subprocess.run(["patch", "-p1", "--no-backup-if-mismatch", "-i", str(HERE / "epilogue.patch")], cwd=src, check=True)
        import shutil
        shutil.copytree(src, out, dirs_exist_ok=True)
    print(f"inert VM draft prepared: {out}")
    print("No profile, selector, native dispatch, or ledger admission is enabled.")


if __name__ == "__main__":
    main()
