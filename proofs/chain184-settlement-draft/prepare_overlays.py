#!/usr/bin/env python3
"""Reconstruct the chain184 payment guest overlays from pinned inputs.

Usage: python3 prepare_overlays.py APTOS_CHECKOUT REGISTRY_CACHE
The generated .chain184-guest directory is local build output, not source.
"""
import hashlib
import importlib.util
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASELINE = ROOT / "proofs/signed-transition-check/guest-graph/prepare.py"
OUTPUT = ROOT / ".chain184-guest"


def run(*args):
    subprocess.run(args, check=True)


def main():
    if len(sys.argv) not in (3, 4):
        raise SystemExit(__doc__)
    ranvier = Path(sys.argv[3]).resolve() if len(sys.argv) == 4 else ROOT
    if OUTPUT.exists():
        raise SystemExit(f"output already exists: {OUTPUT}")
    spec = importlib.util.spec_from_file_location("guest_graph", BASELINE)
    graph = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(graph)
    with tempfile.TemporaryDirectory(prefix=".chain184-prepare-", dir=ROOT) as temporary:
        stage = Path(temporary) / "stage"
        run(sys.executable, str(BASELINE), sys.argv[1], sys.argv[2], str(ranvier), str(stage), "--verify")
        block = stage / "aptos-block-executor"
        expected_input = "4fa02d993cc80c128ca1b5482e7cdc9728dcbd317d2132fc37c026be730d8739"
        expected_output = "4109db9f192204c2be5f5a792d85cf6ad61247633ddd4c1d461656e84172429f"
        if graph.tree_digest(block) != expected_input:
            raise SystemExit("unexpected block executor input digest")
        patch = HERE / "overlays/aptos-block-executor-hardened.patch"
        run("patch", "-d", str(block), "-p1", "--batch", "--forward", "-i", str(patch))
        if graph.tree_digest(block) != expected_output:
            raise SystemExit("unexpected block executor output digest")
        scoped_patch = HERE / "overlays/aptos-block-executor-verify-once.patch"
        run("patch", "-d", str(block), "-p1", "--batch", "--forward", "-i", str(scoped_patch))
        if graph.tree_digest(block) != "ed1ed35e8effdc9eff41ba4fa875cba741b09705757409fdd6e62f5274547b82":
            raise SystemExit("unexpected scoped block executor output digest")
        metadata = HERE / "reproducible-overlays/prepare.py"
        resolver = ROOT / "proofs/signed-transition-check/host-partition/resolve-workspace-inheritance.py"
        run(sys.executable, str(metadata), sys.argv[1], str(stage / "aptos-vm"), str(resolver), str(stage / "metadata"))
        shutil.rmtree(stage / "aptos-vm")
        for crate in ("aptos-vm", "move-vm-types"):
            (stage / "metadata" / crate).rename(stage / crate)
        (stage / "metadata").rmdir()
        # EXPERIMENT (experiment/native-prologue-epilogue): native Rust
        # prologue/epilogue for the fee-payer payment shape. Not qualified.
        native_patch = HERE / "overlays/aptos-vm-native-validation.patch"
        if hashlib.sha256(native_patch.read_bytes()).hexdigest() != "ef814f686686b49b02c0be1ab1c4559ce0e8b20ac6bfe14f95c089949b47a3ad":
            raise SystemExit("unexpected native validation patch digest")
        run("patch", "-d", str(stage / "aptos-vm"), "-p1", "--batch", "--fuzz=0", "-i", str(native_patch))
        if graph.tree_digest(stage / "aptos-vm") != "d86595437cb5403ed9ef967612dfc73c743d54eac8088e57f099f40f608f4577":
            raise SystemExit("unexpected native validation aptos-vm output digest")
        metrics = HERE / "repro-move-vm-metrics/prepare.py"
        run(sys.executable, str(metrics), sys.argv[1], str(stage / "move-vm-metrics"))
        # The diagnostic preparer also stages its own guest and absolute
        # workspace symlinks. They are not dependencies of this guest.
        for name in ("Cargo.toml", "crates"):
            (stage / name).unlink()
        for name in ("adapter", "guest", "proofs"):
            shutil.rmtree(stage / name)
        stage.rename(OUTPUT)
    print(f"chain184 overlays ready: {OUTPUT}")


if __name__ == "__main__":
    main()
