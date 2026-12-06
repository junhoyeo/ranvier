#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build a separate source-only guest overlay graph; never overwrite another graph."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "proofs/chain184-settlement-draft/prepare_overlays.py"
GRAPH = ROOT / "proofs/signed-transition-check/guest-graph/prepare.py"
OUTPUT = ROOT / ".v3-execution-guest"
BEFORE = "ed1ed35e8effdc9eff41ba4fa875cba741b09705757409fdd6e62f5274547b82"
AFTER = "44296cb3880135f99eea08bd58aa2deb295251dc95ea517b3c5a4aec99ae8738"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    if len(sys.argv) not in (3, 4):
        raise SystemExit("usage: prepare.py APTOS_CHECKOUT REGISTRY_CACHE [RANVIER_REPO]")
    if OUTPUT.exists():
        raise SystemExit(f"refusing to overwrite {OUTPUT}")
    with tempfile.TemporaryDirectory(prefix=".v3-execution-prepare-", dir=ROOT) as temp:
        staged = Path(temp) / "graph"
        baseline = load("settlement_overlay", BASE)
        baseline.OUTPUT = staged
        baseline.main()
        graph = load("guest_graph", GRAPH)
        block = staged / "aptos-block-executor"
        if graph.tree_digest(block) != BEFORE:
            raise SystemExit("unexpected v3 overlay input tree")
        patch = ROOT / "proofs/chain184-settlement-draft/overlays/aptos-block-executor-v3-draft.patch"
        subprocess.run(["patch", "-d", str(block), "-p1", "--batch", "--forward", "-i", str(patch)], check=True)
        if graph.tree_digest(block) != AFTER:
            raise SystemExit("unexpected v3 overlay output tree")
        if OUTPUT.exists():
            raise SystemExit(f"refusing to overwrite {OUTPUT}")
        staged.rename(OUTPUT)
    print(f"v3 diagnostic overlay prepared: {OUTPUT}")


if __name__ == "__main__":
    main()
