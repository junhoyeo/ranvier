#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare the native-validation research guest in a new source archive."""

import argparse
import hashlib
import json
import os
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CANONICAL = Path("proofs/chain184-settlement-draft/prepare_overlays.py")
VM_INPUT = "e290dc4bdd9f38219b19088ab873201ba9425016ff1f771378c4903eb7aaef88"
PATCH = "ef814f686686b49b02c0be1ab1c4559ce0e8b20ac6bfe14f95c089949b47a3ad"
VM_OUTPUT = "d86595437cb5403ed9ef967612dfc73c743d54eac8088e57f099f40f608f4577"
# Opt-in variant that decides the framework pin again on every use. Its
# decision helper `pin_memo.rs` is copied next to the patched sources, then a
# delta on top of the tree above is applied. Both files are read from this
# directory, not from the staged revision; the digests of the delta and of the
# resulting tree are checked.
EXACT_PIN_PATCH = "02caf2f12eb070b09eb80fde7a70c92b63ff8d958b586e74451542cea74280ce"
EXACT_PIN_OUTPUT = "fb4955a4109b14c94b4341a80cddc3e03ce7ee710ecad96b2843303f89289d47"


def require_digest(label, actual, expected):
    if actual != expected:
        raise SystemExit(f"unexpected {label} digest: {actual} (expected {expected})")


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aptos_checkout", type=Path)
    parser.add_argument("registry_archives", type=Path)
    parser.add_argument("output", type=Path, help="new directory outside this checkout")
    parser.add_argument("--revision", default="HEAD", help="Git revision or integration tree to stage")
    parser.add_argument("--exact-pin", action="store_true",
                        help="stage the exact-pin variant and its counter census test instead of the cached-pin experiment")
    args = parser.parse_args()
    output = args.output.parent.resolve() / args.output.name
    if output.exists() or output.is_symlink():
        raise SystemExit(f"output already exists: {output}")
    if output.is_relative_to(ROOT):
        raise SystemExit(f"output must be outside the source checkout: {ROOT}")

    # Keep the canonical Cargo path mappings in a private source tree. Only
    # the canonical preparer inside that tree can write its .chain184-guest.
    with tempfile.TemporaryDirectory(prefix=".native-validation-", dir=output.parent) as temporary:
        scratch = Path(temporary)
        archive, stage = scratch / "source.tar", scratch / "source"
        run("git", "-C", str(ROOT), "archive", f"--output={archive}", args.revision)
        with tarfile.open(archive) as source:
            source.extractall(stage, filter="data")
        archive.unlink()

        patch = stage / HERE.relative_to(ROOT) / "aptos-vm.patch"
        require_digest("native validation patch", hashlib.sha256(patch.read_bytes()).hexdigest(), PATCH)
        run(sys.executable, str(stage / CANONICAL), str(args.aptos_checkout.resolve()),
            str(args.registry_archives.resolve()), str(ROOT))

        # Use the same tree hash as the canonical metadata overlay.
        metadata = stage / CANONICAL.parent / "reproducible-overlays/prepare.py"
        tree_digest = runpy.run_path(str(metadata))["tree_digest"]
        baseline_vm = stage / ".chain184-guest/aptos-vm"
        require_digest("native validation input tree", tree_digest(baseline_vm), VM_INPUT)
        vm = stage / ".native-validation/aptos-vm"
        shutil.copytree(baseline_vm, vm)
        run("patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", str(patch), cwd=vm)
        require_digest("native validation output tree", tree_digest(vm), VM_OUTPUT)
        if args.exact_pin:
            variant = HERE / "aptos-vm-exact-pin.patch"
            require_digest("exact-pin patch", hashlib.sha256(variant.read_bytes()).hexdigest(), EXACT_PIN_PATCH)
            shutil.copyfile(HERE / "pin_memo.rs", vm / "src/pin_memo.rs")
            run("patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", str(variant), cwd=vm)
            require_digest("exact-pin output tree", tree_digest(vm), EXACT_PIN_OUTPUT)
            shutil.copyfile(HERE / "exact-pin-census.rs",
                            stage / "crates/ranvier-aptos-executor/tests/native_validation_census.rs")

        # The current executor also compiles v3 constructors. Select the paired
        # manager/environment APIs in this archive only; the payment preparer
        # and its .chain184-guest baseline remain byte-identical.
        block = stage / ".native-validation/aptos-block-executor"
        shutil.copytree(stage / ".chain184-guest/aptos-block-executor", block)
        for relative in (
            "proofs/chain184-settlement-draft/overlays/aptos-block-executor-v3-draft.patch",
            "proofs/general-move-v3/block-executor-escrow.patch",
        ):
            run("patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", str(stage / relative), cwd=block)
        expected = json.loads((stage / "proofs/general-move-v3/overlay-digests.json").read_text())
        require_digest("paired block executor", tree_digest(block), expected["v3-block-executor"])

        # Resolve only the private research lock. Both A/B builds select the
        # same environment/manager and differ only in the VM path below.
        # Paths change after rename, so record relative paths resolved from the
        # guest working directory rather than temporary staging paths.
        overrides = []
        guest = stage / "proofs/chain184-batch-draft"
        for name, path in (("aptos-vm", vm), ("aptos-block-executor", block),
                           ("aptos-vm-environment", stage / "patches/aptos-vm-environment-boundary")):
            overrides += ["--config", f'patch."https://github.com/aptos-labs/aptos-core".{name}.path="{os.path.relpath(path, guest)}"']
        with (stage / ".native-validation/metadata.json").open("x") as metadata_log:
            run("cargo", "+1.97.1", "metadata", "--offline", "--format-version", "1",
                *overrides, cwd=guest, stdout=metadata_log)

        # Reserve the destination instead of replacing a directory that
        # appeared while the patches were being applied.
        output.mkdir()
        stage.rename(output)
    print(f"native validation research source ready: {output}")


if __name__ == "__main__":
    main()
