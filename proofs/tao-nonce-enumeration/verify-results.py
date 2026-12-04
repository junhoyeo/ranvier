#!/usr/bin/env python3
"""Require exactly the legal prefix set and identical full output records."""
import hashlib
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
records = [json.loads(line) for line in path.read_text().splitlines()]
assert len(records) == 999
assert {r["prefix"] for r in records} == set(range(1, 1000))
assert all(r["start"] == r["prefix"] * 1_000_000 for r in records)
assert all(hashlib.sha256(r["stdout"].encode()).hexdigest() == r["stdout_sha256"] for r in records)
assert len({r["stdout"] for r in records}) == 1
assert records[0]["stdout_sha256"] == "88ad09c2a4b6e89f27453ddbe1ddfc0125ba6016710d1f12d3cacff0639cf5c3"
print("999 unique legal starts; complete stdout records identical")
