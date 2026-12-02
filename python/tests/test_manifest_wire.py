"""Manifest schema cases shared with the Rust wire decoder."""

import json
from pathlib import Path

import pytest

from ranvier import InputManifest, ValidationError

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"


@pytest.mark.parametrize("case", json.loads((FIXTURES / "manifest_wire_cases.json").read_text()))
def test_manifest_wire_contract(case) -> None:
    raw = json.loads((FIXTURES / "parity_batch.json").read_text())["manifest"]
    *parts, key = case["path"].split(".")
    parent = raw
    for part in parts:
        parent = parent[int(part) if isinstance(parent, list) else part]
    parent[key] = case["value"]
    if case["valid"]:
        assert InputManifest.from_dict(raw).to_dict() == raw
    else:
        with pytest.raises(ValidationError):
            InputManifest.from_dict(raw)
