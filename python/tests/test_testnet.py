"""Pure artifact checks only: no chain, keyfile, signing or submission in tests."""

import asyncio
from importlib.metadata import version
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from ranvier.models import CheckpointEntry, CheckpointManifest, ZERO_DIGEST
from ranvier.testnet import HOT, METADATA, check_registration, load_checkpoint, run


def checkpoint():
    entry = CheckpointEntry("a" * 64, "b" * 64, "c" * 64, HOT, 700, "d" * 64)
    return CheckpointManifest(1, 2, 3, ZERO_DIGEST, entry.final_state_root, (entry,), 1)


def test_pins_include_the_runtime_of_the_independent_wire_vector():
    fixture = Path(__file__).resolve().parents[2] / "fixtures/testnet-spec497-unsigned-vectors.json"
    vector = json.loads(fixture.read_bytes())
    assert METADATA[vector["spec"]] == vector["metadata_sha256"]


def test_manifest_digest_is_canonical_and_validator_must_match(tmp_path):
    pytest.importorskip("bittensor")
    cp = checkpoint()
    path = tmp_path / "checkpoint.json"
    path.write_text(json.dumps(cp.to_dict(), indent=4))
    assert load_checkpoint(path, cp.digest) == cp
    with pytest.raises(ValueError, match="digest"):
        load_checkpoint(path, "0" * 64)
    raw = cp.to_dict()
    raw["entries"][0]["validator_hotkey"] = "1" * 64
    path.write_text(json.dumps(raw))
    with pytest.raises(ValueError, match="validator"):
        load_checkpoint(path, CheckpointManifest.from_dict(raw).digest)


@pytest.mark.parametrize("failure", ["invalid_encoding", "wrong_digest", "unsupported_version"])
def test_invalid_local_checkpoint_does_not_construct_a_connection(tmp_path, monkeypatch, failure):
    transport = pytest.importorskip("bittensor._transport.interface")
    if (version("bittensor"), version("bittensor-core")) != ("11.3.7", "0.1.14"):
        pytest.skip("operator preflight requires the documented SDK pair")

    def unexpected(*args, **kwargs):
        pytest.fail("local checkpoint validation must finish before opening a connection")

    monkeypatch.setattr(transport, "SubstrateConnection", unexpected)
    raw = checkpoint().to_dict()
    if failure == "unsupported_version":
        raw["version"] = 2
    cp = CheckpointManifest.from_dict(raw)
    path = tmp_path / "checkpoint.json"
    path.write_bytes(json.dumps(raw).encode("utf-16" if failure == "invalid_encoding" else "utf-8"))
    args = SimpleNamespace(cmd="verify-checkpoint", manifest=path,
                           digest=ZERO_DIGEST if failure == "wrong_digest" else cp.digest)
    reason = "invalid checkpoint manifest" if failure == "invalid_encoding" else "canonical digest mismatch"
    with pytest.raises(ValueError, match=reason):
        asyncio.run(run(args))


def test_readback_requires_full_canonical_bytes_and_record_height():
    cp = checkpoint()
    field = cp.commitment_bytes().decode()
    row = {"block": 11, "info": {"fields": [{"BigRaw": field}]}}
    check_registration(row, cp, 11)
    with pytest.raises(ValueError):
        check_registration(row, cp, 12)
    for unrelated in (cp.digest, field + " ", "0x" + field.encode().hex()):
        row["info"]["fields"] = [{"BigRaw": unrelated}]
        with pytest.raises(ValueError):
            check_registration(row, cp, 11)
