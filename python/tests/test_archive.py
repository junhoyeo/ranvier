"""Content addressed archive behaviour."""

from __future__ import annotations

import json

import pytest

from helpers import base_state, compile_batch, chain, transfer
from ranvier import ContentAddressedArchive, IntegrityError
from ranvier.models import ValidationError, canonical_json
from ranvier.state import state_root


def test_put_and_get_bytes_round_trip(archive: ContentAddressedArchive) -> None:
    digest = archive.put_bytes(b"payload")
    assert archive.get_bytes(digest) == b"payload"
    assert archive.has(digest)
    assert archive.put_bytes(b"payload") == digest


def test_storage_is_idempotent_and_sharded(archive: ContentAddressedArchive) -> None:
    digest = archive.put_bytes(b"payload")
    path = archive.path_for(digest)
    assert path.parent.name == digest[2:4]
    assert path.parent.parent.name == digest[:2]


def test_tampered_blob_is_detected(archive: ContentAddressedArchive) -> None:
    digest = archive.put_bytes(b"payload")
    archive.path_for(digest).write_bytes(b"tampered")
    with pytest.raises(IntegrityError):
        archive.get_bytes(digest)


@pytest.mark.parametrize("digest", ["f" * 63, "A" * 64, "z" * 64])
def test_digest_must_be_canonical_lowercase_hex(archive, digest) -> None:
    with pytest.raises(ValidationError):
        archive.path_for(digest)


def test_unknown_kind_is_rejected_before_io(archive) -> None:
    with pytest.raises(ValidationError):
        archive.put_object("unknown", {})
    with pytest.raises(ValidationError):
        archive.get_object("unknown", "0" * 64)
    with pytest.raises(ValidationError):
        archive.list_digests("unknown")
    assert archive.stats()["blobs"] == 0


def test_missing_digest_raises_key_error(archive: ContentAddressedArchive) -> None:
    with pytest.raises(KeyError):
        archive.get_bytes("0" * 64)


def test_kinds_are_indexed_separately(archive: ContentAddressedArchive) -> None:
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    digest = archive.put_manifest(manifest)
    assert digest in archive.list_digests("manifest")
    assert digest not in archive.list_digests("receipt")
    assert archive.get_manifest(digest) == manifest


def test_state_round_trip_uses_content_address(archive: ContentAddressedArchive) -> None:
    state = base_state()
    digest = archive.put_state(state)
    assert digest == state_root(state)
    assert archive.get_state(digest) == state


def test_put_state_and_raw_blob_have_distinct_roots(archive: ContentAddressedArchive) -> None:
    partial = {"accounts": {"reader": {"balance": 7}}, "sequences": {"reader": 3}}
    original_bytes = canonical_json(partial)
    original_root = archive.put_bytes(original_bytes)

    complete = {**partial, "capabilities": {}, "objects": {}}
    portable_root = archive.put_state(partial)

    assert portable_root == state_root(complete)
    assert portable_root != original_root
    assert archive.get_state(portable_root) == complete
    assert archive.get_bytes(portable_root) == canonical_json(complete)
    assert archive.get_bytes(original_root) == original_bytes
    assert canonical_json(partial) == original_bytes


def test_state_tamper_is_detected(archive: ContentAddressedArchive) -> None:
    state = base_state()
    digest = archive.put_state(state)
    blob = json.loads(archive.get_bytes(digest))
    blob["accounts"]["alice"]["balance"] = 1
    archive.path_for(digest).write_text(json.dumps(blob, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    with pytest.raises(IntegrityError):
        archive.get_state(digest)


def test_receipt_round_trip(archive: ContentAddressedArchive) -> None:
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    submission = coordinator.submit(manifest)
    stored = archive.get_receipt(submission.receipt_digest)
    assert stored == submission.receipt
    assert archive.put_receipt(stored) == submission.receipt_digest


def test_verify_counts_every_blob(archive: ContentAddressedArchive) -> None:
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    coordinator.submit(manifest)
    written = archive.stats()["blobs"]
    assert archive.verify() == written


def test_stats_reports_kind_counts(archive: ContentAddressedArchive) -> None:
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    coordinator.submit(manifest)
    stats = archive.stats()
    assert stats["manifests"] == 1
    assert stats["receipts"] == 1
    assert stats["states"] >= 2


def test_put_object_rejects_non_canonical_values(archive: ContentAddressedArchive) -> None:
    from ranvier.models import CanonicalizationError

    with pytest.raises(CanonicalizationError):
        archive.put_object("manifest", {"amount": 1.5})
