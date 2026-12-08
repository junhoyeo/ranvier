#!/usr/bin/env python3
"""Reconstruct and verify the pinned RV64 dependencies for the general guest."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def tree_digest(path):
    digest = hashlib.sha256()
    for entry in sorted(path.rglob("*")):
        if entry.is_file() and entry.name != ".DS_Store":
            digest.update(str(entry.relative_to(path)).encode())
            digest.update(hashlib.sha256(entry.read_bytes()).hexdigest().encode())
    return digest.hexdigest()


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: prepare_overlays.py APTOS_CHECKOUT REGISTRY_ARCHIVE_CACHE")
    baseline = ROOT / ".chain184-guest"
    if not baseline.exists():
        subprocess.run([
            sys.executable,
            str(ROOT / "proofs/chain184-settlement-draft/prepare_overlays.py"),
            sys.argv[1], sys.argv[2],
        ], check=True)
    expected = json.loads((HERE / "overlay-digests.json").read_text())
    for name, wanted in expected.items():
        if name not in {"v3-aptos-vm", "v3-block-executor"} and tree_digest(baseline / name) != wanted:
            raise SystemExit(f"incorrect reconstructed overlay: {name}")

    output = ROOT / ".v3-guest"
    block = output / "aptos-block-executor"
    vm = output / "aptos-vm"
    if output.exists():
        if not block.is_dir() or tree_digest(block) != expected["v3-block-executor"]:
            raise SystemExit("existing v3 block executor differs from the pinned overlay")
        if vm.exists():
            if not vm.is_dir() or tree_digest(vm) != expected["v3-aptos-vm"]:
                raise SystemExit("existing v3 aptos-vm differs from the pinned overlay")
        else:
            subprocess.run([
                sys.executable,
                str(HERE / "vm/prepare.py"),
                str(baseline / "aptos-vm"),
                str(vm),
            ], check=True)
            if tree_digest(vm) != expected["v3-aptos-vm"]:
                raise SystemExit("v3 aptos-vm output digest mismatch")
    else:
        with tempfile.TemporaryDirectory(prefix=".v3-prepare-", dir=ROOT) as temporary:
            stage = Path(temporary) / "stage"
            shutil.copytree(baseline / "aptos-block-executor", stage / "aptos-block-executor")
            subprocess.run([
                "patch", "-d", str(stage / "aptos-block-executor"),
                "-p1", "--batch", "--forward", "-i",
                str(ROOT / "proofs/chain184-settlement-draft/overlays/aptos-block-executor-v3-draft.patch"),
            ], check=True)
            subprocess.run([
                "patch", "-d", str(stage / "aptos-block-executor"),
                "-p1", "--batch", "--forward", "-i",
                str(HERE / "block-executor-escrow.patch"),
            ], check=True)
            if tree_digest(stage / "aptos-block-executor") != expected["v3-block-executor"]:
                raise SystemExit("v3 block executor output digest mismatch")
            subprocess.run([
                sys.executable,
                str(HERE / "vm/prepare.py"),
                str(baseline / "aptos-vm"),
                str(stage / "aptos-vm"),
            ], check=True)
            if tree_digest(stage / "aptos-vm") != expected["v3-aptos-vm"]:
                raise SystemExit("v3 aptos-vm output digest mismatch")
            stage.rename(output)
    print("general Move v3 guest overlays verified")


if __name__ == "__main__":
    main()
