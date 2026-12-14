"""The Rust node and the Python package consume the same synthetic checkpoint cases."""

from pathlib import Path

import pytest

from ranvier.models import CheckpointEntry, CheckpointManifest, ValidationError, parse_reference_json

FIXTURE = parse_reference_json((Path(__file__).resolve().parents[2] / "fixtures/reference_checkpoint_wire.json").read_bytes())
RAW = FIXTURE["checkpoint"]


def omissions_and_edits(raw, edits):
    for key in raw:
        yield {k: v for k, v in raw.items() if k != key}
    for key, values in edits.items():
        for value in values:
            yield {**raw, key: value}


def test_decoded_checkpoint_preserves_both_commitments():
    cp = CheckpointManifest.from_dict(RAW)
    assert cp.to_dict() == RAW
    assert cp.digest == FIXTURE["expected_digest"]
    assert cp.commitment_bytes() == FIXTURE["expected_commitment_utf8"].encode()
    alt = FIXTURE["other_valid"]  # structural acceptance, not an eligible weight plan
    assert CheckpointManifest.from_dict(alt).to_dict() == alt
    assert CheckpointManifest.from_dict({**RAW, "entries": []}).entries == ()


def test_checkpoint_and_entry_decoders_enforce_the_shared_schema():
    for raw in omissions_and_edits(RAW, FIXTURE["invalid_checkpoint_edits"]):
        with pytest.raises(ValidationError):
            CheckpointManifest.from_dict(raw)
    for entry in omissions_and_edits(RAW["entries"][0], FIXTURE["invalid_entry_edits"]):
        with pytest.raises(ValidationError):
            CheckpointEntry.from_dict(entry)
        with pytest.raises(ValidationError):
            CheckpointManifest.from_dict({**RAW, "entries": [entry]})


def test_unencodable_checkpoint_label_is_a_validation_error():
    with pytest.raises(ValidationError):
        CheckpointManifest.from_dict({**RAW, "entries": [{**RAW["entries"][0], "miner_hotkey": "\ud800"}]})
