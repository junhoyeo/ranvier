#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reject stale generated v3 guest dependency trees before building."""
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
GRAPH = ROOT / "proofs/signed-transition-check/guest-graph/prepare.py"
spec = importlib.util.spec_from_file_location("guest_graph", GRAPH)
graph = importlib.util.module_from_spec(spec)
spec.loader.exec_module(graph)
expected = json.loads((HERE / "expected-trees.json").read_text())
stage = ROOT / ".v3-execution-guest"
actual_names = {path.name for path in stage.iterdir()}
if actual_names != set(expected):
    raise SystemExit(f"unexpected staged entries: {sorted(actual_names ^ set(expected))}")
for name, digest in expected.items():
    root = stage / name
    if not root.is_dir() or root.is_symlink() or any(p.is_symlink() for p in root.rglob("*")):
        raise SystemExit(f"invalid or symlinked staged tree: {name}")
    actual = graph.tree_digest(root)
    if actual != digest:
        raise SystemExit(f"stale generated tree {name}: {actual}, expected {digest}")
print(f"verified {len(expected)} generated dependency trees")
