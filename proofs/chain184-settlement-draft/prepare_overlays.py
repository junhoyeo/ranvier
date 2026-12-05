#!/usr/bin/env python3
"""Reconstruct the chain184 payment guest overlays from pinned inputs.

Usage: python3 prepare_overlays.py APTOS_CHECKOUT REGISTRY_CACHE
The generated .chain184-guest directory is local build output, not source.
"""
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
        for crate, patch_name, expected in (
            ("aptos-vm", "aptos-vm-publish-candidates.patch",
             "7a195c1f9b04cb9b7e27b1bbe252f988ae717ba848ec4f5823c574a3460c022f"),
            ("aptos-block-executor", "aptos-block-executor-publish-candidates.patch",
             "ed98dd3fa96ed545291763a6f6ffc7e0f774526aad8dcbc5d98a6f36d9f7704b"),
        ):
            patch = HERE / "overlays" / patch_name
            run("patch", "-d", str(stage / crate), "-p1", "--batch", "--forward", "--fuzz=0", "-i", str(patch))
            if graph.tree_digest(stage / crate) != expected:
                raise SystemExit(f"unexpected publish-candidate overlay: {crate}")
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
