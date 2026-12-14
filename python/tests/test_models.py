"""Canonical encoding, model invariants, and commitment stability."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from helpers import compile_batch, chain, transfer
from ranvier import (
    BlockContext,
    CheckpointEntry,
    CheckpointManifest,
    GasParameters,
    IdempotencyKey,
    InputManifest,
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
    MAX_SAFE_INTEGER,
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


@pytest.mark.parametrize("value", ["\ud800", {"\ud800": 1}, {"a": [{"\udfff": 1}]}])
def test_canonical_json_rejects_text_that_is_not_utf8_in_values_and_keys(value) -> None:
    with pytest.raises(CanonicalizationError):
        canonical_json(value)


def test_canonical_json_keeps_valid_non_ascii_text_unchanged() -> None:
    assert canonical_json({"\u00e9": "\U0001f600", "a": 1}) == b'{"a":1,"\xc3\xa9":"\xf0\x9f\x98\x80"}'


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


FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
PARITY_RECEIPT = json.loads((FIXTURES / "parity_batch.json").read_text())["receipt"]
ABSENT = object()
MAX = MAX_SAFE_INTEGER

# Edits of the v1 receipt in fixtures/parity_batch.json, keyed by a dotted path. Result 0 is a
# success with three writes and an event; results 3 and 6 are aborts. ABSENT deletes the key and
# any other value replaces it. Each edit of INVALID_RECEIPT_EDITS must be a ValidationError.
INVALID_RECEIPT_EDITS = {
    "version": [ABSENT, None, True, 0, 2, 1.0, "1"],
    "extra": [1],
    "mode": ["sequential_only"],
    "metrics": [{}],
    "manifest_digest": [ABSENT, "ab", "AB" * 32],
    "worker_name": [ABSENT, 7, "", "\ud800"],
    "worker_version": [ABSENT, "", "\udfff"],
    "total_gas_used": [ABSENT, True, 1.5, -1, MAX + 1, 478],
    "transactions": [ABSENT, None, {}, "x", []],
    "transactions.0": [None, []],
    "transactions.0.extra": [1],
    "transactions.0.index": [ABSENT, True, 0.0, -1, 1, MAX + 1],
    "transactions.0.status": [ABSENT, 0, "other", "SUCCESS"],
    "transactions.0.abort_code": [ABSENT, 0, 5],
    "transactions.0.gas_used": [ABSENT, True, 1.5, -1, MAX + 1],
    "transactions.0.sequence_number": [ABSENT, True, 1.5, -1, MAX + 1],
    "transactions.0.writes": [ABSENT, None, {}, "x"],
    "transactions.0.events": [ABSENT, None, {}, "x"],
    "transactions.3.abort_code": [ABSENT, None, True, 1.5, 0, -1, MAX + 1],
    "transactions.3.status": ["success", "other"],
    "transactions.0.writes.0": [None, "k", [], {}, {"key": "k", "extra": 1}]
    + [{"key": "k", "deleted": flag} for flag in (None, 0, 1, 1.0, "true", "false", "", [], {})]
    + [{"key": "k", "deleted": True, "value": value} for value in (0, 1, "", "x", False, [], {})],
    "transactions.0.writes.0.key": [ABSENT, 7, "", "\ud800"],
    "transactions.0.events.0": [
        None, [], {"type": "t"}, {"data": {}}, {"type": "t", "data": {}, "extra": 1},
    ],
    "transactions.0.events.0.type": [ABSENT, 7, "", "\ud800"],
    "transactions.0.events.0.data": [ABSENT, None, [], "x"],
}
# Forms that stay valid: an abort code at both ends of its range, a discard, empty lists, a
# deletion with an absent or null value, and every JSON leaf the canonical profile can encode.
VALID_RECEIPT_EDITS = {
    "transactions.3.abort_code": [1, MAX],
    "transactions.3.status": ["discard"],
    "transactions.0.writes": [[]],
    "transactions.0.events": [[]],
    "transactions.0.writes.0": [
        {"key": "k", "deleted": True},
        {"key": "k", "deleted": True, "value": None},
    ],
    "transactions.0.writes.0.value": [None, MAX, -MAX, "text", [1, {"a": None}], {"a": {"b": True}}],
    "transactions.0.events.0.data": [{}, {"amount": MAX}],
}
# Values the canonical profile refuses: floats, integers outside the safe range, text that is not
# UTF-8 (as a value or as a mapping key), bytes and non string mapping keys.
NONCANONICAL_LEAVES = [
    1.5, 1.0, float("nan"), float("inf"), MAX + 1, -MAX - 1, "\ud800", {"\ud800": 1}, b"x", {1: "x"},
    [1, {"a": 1.5}], {"a": {"b": [MAX + 1]}},
]


def _edited_receipt(path: str, value: object) -> dict:
    raw = copy.deepcopy(PARITY_RECEIPT)
    *parents, last = path.split(".")
    node = raw
    for part in parents:
        node = node[int(part)] if isinstance(node, list) else node[part]
    if isinstance(node, list):
        node[int(last)] = value
    elif value is ABSENT:
        del node[last]
    else:
        node[last] = value
    return raw


def _edits(table: dict) -> list:
    return [
        pytest.param(path, value, id=f"{path}={'<absent>' if value is ABSENT else repr(value)}")
        for path, values in table.items()
        for value in values
    ]


@pytest.mark.parametrize("path,value", _edits(INVALID_RECEIPT_EDITS))
def test_receipt_decoder_rejects_malformed_v1_receipts(path, value) -> None:
    with pytest.raises(ValidationError):
        ResultReceipt.from_dict(_edited_receipt(path, value))


@pytest.mark.parametrize("path,value", _edits(VALID_RECEIPT_EDITS))
def test_receipt_decoder_keeps_valid_forms(path, value) -> None:
    receipt = ResultReceipt.from_dict(_edited_receipt(path, value))
    assert ResultReceipt.from_dict(receipt.to_dict()) == receipt
    assert len(receipt.digest) == 64


@pytest.mark.parametrize(
    "status,code,valid",
    [
        (STATUS_SUCCESS, None, True),
        (STATUS_SUCCESS, 0, False),
        (STATUS_SUCCESS, 1, False),
        (STATUS_ABORT, 1, True),
        (STATUS_ABORT, MAX, True),
        (STATUS_ABORT, None, False),
        (STATUS_ABORT, 0, False),
        (STATUS_ABORT, -1, False),
        (STATUS_ABORT, True, False),
        (STATUS_ABORT, MAX + 1, False),
        ("discard", 3, True),
        ("discard", None, False),
        ("discard", 0, False),
        ("other", None, False),
    ],
)
def test_result_status_and_abort_code_must_pair(status, code, valid) -> None:
    raw = {
        "index": 0,
        "status": status,
        "abort_code": code,
        "gas_used": 0,
        "sequence_number": 0,
        "writes": [],
        "events": [],
    }
    if valid:
        assert TransactionResult.from_dict(raw).to_dict() == raw
    else:
        with pytest.raises(ValidationError):
            TransactionResult.from_dict(raw)


@pytest.mark.parametrize("decoder", [ResultReceipt, TransactionResult, StateWrite, EventRecord])
@pytest.mark.parametrize("raw", [None, [], "x", 1, True, {1: 0, "x": 1}])
def test_receipt_decoders_reject_non_objects_and_non_string_field_names(decoder, raw) -> None:
    with pytest.raises(ValidationError):
        decoder.from_dict(raw)


@pytest.mark.parametrize("leaf", NONCANONICAL_LEAVES, ids=repr)
@pytest.mark.parametrize(
    "path,wrap",
    [
        ("transactions.0.writes.0.value", lambda leaf: leaf),
        ("transactions.0.events.0.data", lambda leaf: {"leaf": leaf}),
    ],
)
def test_receipt_decoder_rejects_leaves_the_canonical_profile_cannot_encode(path, wrap, leaf) -> None:
    with pytest.raises(CanonicalizationError):
        canonical_json(wrap(leaf))
    with pytest.raises(ValidationError):
        ResultReceipt.from_dict(_edited_receipt(path, wrap(leaf)))


@pytest.mark.parametrize(
    "raw,canonical",
    [
        ({"key": "k"}, b'{"key":"k","value":null}'),
        ({"key": "k", "value": None}, b'{"key":"k","value":null}'),
        ({"key": "k", "value": 3, "deleted": False}, b'{"key":"k","value":3}'),
        ({"key": "k", "deleted": True}, b'{"deleted":true,"key":"k"}'),
        ({"key": "k", "deleted": True, "value": None}, b'{"deleted":true,"key":"k"}'),
    ],
)
def test_write_optional_forms_normalize_to_the_canonical_encoding(raw, canonical) -> None:
    assert canonical_json(StateWrite.from_dict(raw).to_dict()) == canonical


@pytest.mark.parametrize("name", ["parity_batch.json", "parity_gas_contention.json"])
def test_parity_fixture_receipts_decode_to_their_committed_bytes(name) -> None:
    fixture = json.loads((FIXTURES / name).read_text())
    receipt = ResultReceipt.from_dict(fixture["receipt"])
    assert canonical_json(receipt.to_dict()) == canonical_json(fixture["receipt"])
    assert receipt.digest == fixture["expected"]["receipt_digest"]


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
