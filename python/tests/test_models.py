"""Canonical encoding, model invariants, and commitment stability."""

from __future__ import annotations

import hashlib
import json

import pytest

from helpers import base_state, compile_batch, chain, transfer
from ranvier import (
    BlockContext,
    CheckpointEntry,
    CheckpointManifest,
    ConflictError,
    GasParameters,
    IdempotencyKey,
    InputManifest,
    IntegrityError,
    PolicyModuleDescriptor,
    ResultReceipt,
    Transaction,
    TransactionResult,
    ValidationError,
    VmDescriptor,
    canonical_json,
    digest_hex,
    sha256_hex,
)
from ranvier.models import (
    CanonicalizationError,
    EventRecord,
    StateWrite,
    STATUS_ABORT,
    STATUS_SUCCESS,
    frozendict,
)


def test_canonical_json_sorts_keys_and_drops_whitespace() -> None:
    assert canonical_json({"b": 1, "a": [2, 3]}) == b'{"a":[2,3],"b":1}'


def test_canonical_json_rejects_floats() -> None:
    with pytest.raises(CanonicalizationError):
        canonical_json({"amount": 1.5})


def test_canonical_json_rejects_bytes() -> None:
    with pytest.raises(CanonicalizationError):
        canonical_json({"blob": b"\x00"})


def test_canonical_json_rejects_unsafe_integers() -> None:
    with pytest.raises(CanonicalizationError):
        canonical_json({"amount": 2**53})


def test_canonical_json_rejects_non_string_keys() -> None:
    with pytest.raises(CanonicalizationError):
        canonical_json({1: "one"})


def test_digest_hex_matches_sha256_of_canonical_bytes() -> None:
    value = {"b": 1, "a": "text"}
    assert digest_hex(value) == hashlib.sha256(b'{"a":"text","b":1}').hexdigest()
    assert sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_digest_is_independent_of_mapping_insertion_order() -> None:
    left = {"x": 1, "y": {"p": 2, "q": 3}}
    right = {"y": {"q": 3, "p": 2}, "x": 1}
    assert digest_hex(left) == digest_hex(right)


def test_manifest_digest_is_identical_for_equivalent_manifests(archive) -> None:
    coordinator = chain(archive)
    first = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    second = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    assert first.digest == second.digest
    assert InputManifest.from_dict(json.loads(json.dumps(first.to_dict()))) == first


def test_manifest_rejects_non_positional_indexes(archive) -> None:
    coordinator = chain(archive)
    with pytest.raises(ValidationError):
        coordinator.compile_manifest(
            [
                {"index": 1, "sender": "alice", "sequence_number": 0, "payload": {"kind": "transfer"}},
                {"index": 0, "sender": "alice", "sequence_number": 1, "payload": {"kind": "transfer"}},
            ],
            height=1,
            block_hash="ab" * 32,
            timestamp_secs=1_000,
        )


def test_transaction_payload_is_deeply_frozen() -> None:
    transaction = Transaction(
        index=0,
        sender="alice",
        sequence_number=0,
        payload={"kind": "transfer", "nested": {"to": "bob"}},
    )
    assert isinstance(transaction.payload, frozendict)
    with pytest.raises(TypeError):
        transaction.payload["kind"] = "read"
    with pytest.raises(TypeError):
        transaction.payload["nested"]["to"] = "carol"


def test_manifest_is_immutable() -> None:
    manifest = InputManifest(
        network_domain="test",
        epoch=0,
        round=0,
        parent_state_root="00" * 32,
        gas_parameters=GasParameters(max_gas_per_tx=100, gas_unit_price=1),
        vm=VmDescriptor(name="test", version="0"),
        policy_module=PolicyModuleDescriptor(address="0xranvier", module="payment_vault", version=1),
        block_context=BlockContext(height=1, hash="11" * 32, timestamp_secs=5),
        transactions=(),
    )
    with pytest.raises(Exception):
        manifest.round = 2


def test_manifest_rejects_short_digest() -> None:
    with pytest.raises(ValidationError):
        BlockContext(height=1, hash="ab", timestamp_secs=1)


def _receipt(**overrides) -> ResultReceipt:
    result = TransactionResult(
        index=0,
        status=STATUS_SUCCESS,
        abort_code=None,
        gas_used=50,
        sequence_number=1,
        writes=(StateWrite("accounts/alice/balance", 990),),
        events=(EventRecord("0x1::coin::TransferEvent", {"amount": 10}),),
    )
    payload = {
        "manifest_digest": "aa" * 32,
        "parent_state_root": "bb" * 32,
        "final_state_root": "cc" * 32,
        "mode": "sequential_only",
        "worker_name": "test",
        "worker_version": "0.0.1",
        "transactions": (result,),
        "total_gas_used": 50,
        "metrics": {},
    }
    payload.update(overrides)
    return ResultReceipt(**payload)


def test_receipt_metrics_are_excluded_from_the_commitment() -> None:
    plain = _receipt(metrics={"latency_ms": 10})
    noisy = _receipt(metrics={"latency_ms": 900, "rss_kb": 1234})
    assert plain.digest == noisy.digest
    assert "metrics" not in plain.to_dict()
    assert plain.to_dict() == noisy.to_dict()


def test_receipt_rejects_inconsistent_total_gas() -> None:
    with pytest.raises(ValidationError):
        _receipt(total_gas_used=51)


def test_receipt_rejects_abort_code_on_success() -> None:
    with pytest.raises(ValidationError):
        TransactionResult(
            index=0,
            status=STATUS_SUCCESS,
            abort_code=5,
            gas_used=1,
            sequence_number=0,
            writes=(),
            events=(),
        )


def test_receipt_requires_abort_code_on_abort() -> None:
    with pytest.raises(ValidationError):
        TransactionResult(
            index=0,
            status=STATUS_ABORT,
            abort_code=0,
            gas_used=1,
            sequence_number=0,
            writes=(),
            events=(),
        )


def test_receipt_round_trip_preserves_digest() -> None:
    receipt = _receipt()
    restored = ResultReceipt.from_dict(receipt.to_dict())
    assert restored == receipt
    assert restored.digest == receipt.digest


def test_receipt_rejects_unknown_fields() -> None:
    payload = _receipt().to_dict()
    payload["extra"] = 1
    with pytest.raises(ValidationError):
        ResultReceipt.from_dict(payload)


def test_idempotency_key_is_stable_across_gas_repricing(archive) -> None:
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    repriced = compile_batch(
        coordinator,
        [transfer("alice", "bob", 10)],
        timestamp=1_000,
    )
    repriced = InputManifest(
        network_domain=repriced.network_domain,
        epoch=repriced.epoch,
        round=repriced.round,
        parent_state_root=repriced.parent_state_root,
        gas_parameters=GasParameters(max_gas_per_tx=300_000, gas_unit_price=250),
        vm=repriced.vm,
        policy_module=repriced.policy_module,
        block_context=repriced.block_context,
        transactions=repriced.transactions,
    )
    first_key = IdempotencyKey.from_manifest(manifest)
    second_key = IdempotencyKey.from_manifest(repriced)
    assert first_key.key == second_key.key
    assert first_key.manifest_digest != second_key.manifest_digest


def test_idempotency_key_changes_with_transaction_content(archive) -> None:
    coordinator = chain(archive)
    first = IdempotencyKey.from_manifest(compile_batch(coordinator, [transfer("alice", "bob", 10)]))
    second = IdempotencyKey.from_manifest(compile_batch(coordinator, [transfer("alice", "bob", 11)]))
    assert first.key != second.key


def test_checkpoint_manifest_commitment_is_compact_and_verifiable() -> None:
    entry = CheckpointEntry(
        manifest_digest="aa" * 32,
        result_digest="bb" * 32,
        miner_hotkey="miner",
        validator_hotkey="validator",
        score_micro=500_000,
        final_state_root="cc" * 32,
    )
    checkpoint = CheckpointManifest(
        netuid=1,
        epoch=3,
        height=9,
        parent_checkpoint="00" * 32,
        state_root="cc" * 32,
        entries=(entry,),
        total_transactions=4,
    )
    body = checkpoint.commitment_bytes()
    assert len(body) < 400
    assert checkpoint.digest == digest_hex(checkpoint.to_dict())
    assert CheckpointManifest.from_dict(checkpoint.to_dict()) == checkpoint


def test_checkpoint_rejects_bad_entry_digest() -> None:
    with pytest.raises(ValidationError):
        CheckpointEntry(
            manifest_digest="zz",
            result_digest="bb" * 32,
            miner_hotkey="m",
            validator_hotkey="v",
            score_micro=1,
            final_state_root="cc" * 32,
        )
