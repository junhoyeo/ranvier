# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline conformance of the experimental address CLI with the committed vectors."""

import json
from pathlib import Path
import runpy
import subprocess
import sys

import pytest

EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "typed-actions"


def run(*args):
    return subprocess.run([sys.executable, EXAMPLE / "derive_address.py", *args], capture_output=True, text=True)


@pytest.mark.parametrize("profile, module, filename", [
    ("prototype", "0xcafe", "golden.json"), ("chain184", "0x1", "golden-chain184.json"),
])
def test_matches_committed_address_vector(profile, module, filename):
    fixture = json.loads((EXAMPLE / filename).read_bytes())
    wallet = fixture["message"]["wallet"]
    for text in [wallet, wallet.lower()]:
        result = run("--profile", profile, text)
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == {
            "authenticator": f"{module}::eip712_account::authenticate",
            "wallet": wallet.lower(),
            "abstractPublicKey": fixture["abstractPublicKey"],
            "account": fixture["message"]["account"],
        }


def test_raw_api_preserves_leading_zero_bytes_and_rejects_display_text():
    derive_from_bytes = runpy.run_path(EXAMPLE / "derive_address.py")["derive_from_bytes"]
    vector = json.loads((EXAMPLE / "address-leading-zero.json").read_bytes())
    raw = bytes(range(20))
    assert "0x" + raw.hex() == vector["wallet"]
    for profile, account in vector["accounts"].items():
        record = derive_from_bytes(profile, raw)
        assert record["abstractPublicKey"] == vector["abstractPublicKey"]
        assert record["account"] == account
        assert record["wallet"] == vector["wallet"]
    for text in (vector["wallet"], vector["wallet"].encode("ascii"), raw.hex().encode("ascii")):
        with pytest.raises(ValueError, match="20 raw bytes"):
            derive_from_bytes("chain184", text)


@pytest.mark.parametrize("args", [
    ["0x" + "ab" * 20], ["--profile", "production", "0x" + "ab" * 20],
    ["--profile", "prototype", "0xab"], ["--profile", "prototype", "0x" + "zz" * 20],
])
def test_incomplete_or_unknown_identity_does_not_emit_an_address(args):
    result = run(*args)
    assert result.returncode == 2
    assert result.stdout == ""
