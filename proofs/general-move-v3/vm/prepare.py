#!/usr/bin/env python3
"""Materialize the pinned #326 v3 storage-escrow Aptos VM overlay.

Usage:
    python3 proofs/general-move-v3/vm/prepare.py BASELINE_APTOS_VM OUTPUT_APTOS_VM

The output is published only after the baseline, patch, and resulting tree
match their pinned SHA-256 digests.  OUTPUT_APTOS_VM must not already exist.
"""
import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
PATCH = HERE / "aptos-vm-v3-escrow.patch"
BASELINE_DIGEST = "e290dc4bdd9f38219b19088ab873201ba9425016ff1f771378c4903eb7aaef88"
# Filled after the minimal patch is finalized and independently materialized.
OUTPUT_DIGEST = "2a6571521d0946f87da9f5ff7d8fb93232880b68b9b08f0dfcb4dec85754c73a"
PATCH_DIGEST = "779cf0fa7a8cf464176b1a7320eb5cfb58f03ff7c51d4485f2fbd52b733706d7"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name != ".DS_Store":
            digest.update(str(path.relative_to(root)).encode())
            digest.update(sha256_file(path).encode())
    return digest.hexdigest()


def require_digest(label: str, actual: str, expected: str) -> None:
    if actual != expected:
        raise SystemExit(f"{label}: {actual} != {expected}")


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    baseline = Path(sys.argv[1]).resolve()
    output = Path(sys.argv[2]).resolve()
    if not baseline.is_dir():
        raise SystemExit(f"baseline VM is not a directory: {baseline}")
    if output.exists():
        raise SystemExit(f"output already exists: {output}")
    if not output.parent.is_dir():
        raise SystemExit(f"output parent does not exist: {output.parent}")

    require_digest("baseline aptos-vm", tree_digest(baseline), BASELINE_DIGEST)
    require_digest("v3 aptos-vm patch", sha256_file(PATCH), PATCH_DIGEST)

    with tempfile.TemporaryDirectory(prefix=".v3-vm-prepare-", dir=output.parent) as temporary:
        stage = Path(temporary) / "aptos-vm"
        shutil.copytree(baseline, stage)
        subprocess.run(
            ["patch", "-d", str(stage), "-p1", "--batch", "--fuzz=0", "-i", str(PATCH)],
            check=True,
        )
        require_digest("v3 aptos-vm output", tree_digest(stage), OUTPUT_DIGEST)
        stage.rename(output)
    print(f"verified v3 aptos-vm overlay: {output}")


if __name__ == "__main__":
    main()
