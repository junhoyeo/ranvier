#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reject a stale block executor overlay before a diagnostic build."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GRAPH = ROOT / "proofs/signed-transition-check/guest-graph/prepare.py"
spec = importlib.util.spec_from_file_location("guest_graph", GRAPH)
graph = importlib.util.module_from_spec(spec)
spec.loader.exec_module(graph)
from prepare import AFTER

actual = graph.tree_digest(ROOT / ".v3-execution-guest/aptos-block-executor")
if actual != AFTER:
    raise SystemExit(f"stale v3 block executor overlay: {actual}, expected {AFTER}")
print(f"verified v3 block executor overlay: {actual}")
