#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fail if an SP1 public stream differs from the native Aptos reference."""
import pathlib
import sys

if len(sys.argv) != 3:
    raise SystemExit("usage: compare.py EXPECTED PUBLIC_STREAM")
expected = pathlib.Path(sys.argv[1]).read_bytes()
actual = pathlib.Path(sys.argv[2]).read_bytes()
if len(actual) != len(expected):
    raise SystemExit(f"wrong length: {len(actual)} != {len(expected)}")
for index, (left, right) in enumerate(zip(expected, actual)):
    if left != right:
        raise SystemExit(f"case {index}: native={left}, guest={right}")
print(f"matched all {len(expected)} bytes")
