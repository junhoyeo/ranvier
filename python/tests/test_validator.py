"""Validator replay, mismatch detection, utility scoring, weights, checkpoints."""

from __future__ import annotations

import pytest

from helpers import base_state, chain, compile_batch, transfer, vault_pay
from ranvier import (
    CheckpointPublisher,
    ContentAddressedArchive,
    Ed25519Hotkey,
    InProcessWorker,
    Miner,
    MockSubtensorClient,
    ReferenceExecutor,
    SignedReceipt,
    Validator,
    WorkloadGenerator,
    attestation_message,
    bounded_latency_utility,
)
from ranvier.models import (
    EventRecord,
    ValidationError,
    ResultReceipt,
    StateWrite,
    STATUS_ABORT,
    STATUS_SUCCESS,
    TransactionResult,
)
from ranvier.validator import PROFILES, ValidatorError


def honest(archive, hotkey, transactions, state=None, timestamp=1_000):
    state = state or base_state()
    coordinator = chain(archive, state)
    manifest = compile_batch(coordinator, transactions, timestamp=timestamp)
    signed = Miner(archive, InProcessWorker(), hotkey).execute_batch(manifest, state)
    return manifest, state, signed


def craft(hotkey: Ed25519Hotkey, manifest, receipt: ResultReceipt) -> SignedReceipt:
    signature = hotkey.sign(attestation_message(manifest.digest, receipt.digest))
    return SignedReceipt(
        input_digest=manifest.digest,
        output_digest=receipt.digest,
        hotkey=hotkey.public_key_hex(),
        scheme=hotkey.scheme,
        signature=signature,
        receipt=receipt,
        latency_ms=10,
    )


def replace_receipt(receipt: ResultReceipt, **overrides) -> ResultReceipt:
    payload = {
        "manifest_digest": receipt.manifest_digest,
        "parent_state_root": receipt.parent_state_root,
        "final_state_root": receipt.final_state_root,
        "mode": receipt.mode,
        "worker_name": receipt.worker_name,
        "worker_version": receipt.worker_version,
        "transactions": receipt.transactions,
        "total_gas_used": receipt.total_gas_used,
    }
    payload.update(overrides)
    return ResultReceipt(**payload)


def test_honest_receipt_is_accepted(archive, hotkey) -> None:
    manifest, state, signed = honest(archive, hotkey, [transfer("alice", "bob", 10)])
    outcome = Validator(archive).verify(signed, manifest, state)
    assert outcome.accepted
    assert outcome.mismatches == ()
    assert outcome.expected_digest == signed.receipt.digest


def test_unavailable_local_state_is_not_a_miner_rejection(archive, hotkey, tmp_path) -> None:
    manifest, _, signed = honest(archive, hotkey, [transfer("alice", "bob", 10)])
    validator = Validator(ContentAddressedArchive(tmp_path / "validator"))
    with pytest.raises(ValidatorError, match=manifest.parent_state_root) as error:
        validator.verify(signed, manifest)
    assert isinstance(error.value.__cause__, KeyError)
    with pytest.raises(ValidatorError, match="parent state hashes to"):
        validator.verify(signed, manifest, {})


def test_gas_inflation_is_detected(archive, hotkey) -> None:
    manifest, state, signed = honest(archive, hotkey, [transfer("alice", "bob", 10)])
    inflated = tuple(
        TransactionResult(
            index=item.index,
            status=item.status,
            abort_code=item.abort_code,
            gas_used=item.gas_used + 5,
            sequence_number=item.sequence_number,
            writes=item.writes,
            events=item.events,
        )
        for item in signed.receipt.transactions
    )
    tampered = replace_receipt(
        signed.receipt,
        transactions=inflated,
        total_gas_used=sum(item.gas_used for item in inflated),
    )
    outcome = Validator(archive).verify(craft(hotkey, manifest, tampered), manifest, state)
    assert not outcome.accepted
    assert any("gas" in mismatch for mismatch in outcome.mismatches)


def test_missing_policy_abort_is_detected(archive, hotkey) -> None:
    transactions = [vault_pay("agent:00", "cap:1", 0, "carol", 10)]
    manifest, state, signed = honest(archive, hotkey, transactions)
    assert signed.receipt.transactions[0].status == STATUS_ABORT
    faked = TransactionResult(
        index=0,
        status=STATUS_SUCCESS,
        abort_code=None,
        gas_used=signed.receipt.transactions[0].gas_used,
        sequence_number=1,
        writes=(StateWrite("accounts/carol/balance", 10), StateWrite("sequences/agent:00", 1)),
        events=(EventRecord("0xranvier::payment_vault::PaymentExecuted", {"amount": 10}),),
    )
    tampered = replace_receipt(signed.receipt, transactions=(faked,))
    outcome = Validator(archive).verify(craft(hotkey, manifest, tampered), manifest, state)
    assert not outcome.accepted
    assert any("status" in mismatch for mismatch in outcome.mismatches)
    assert not outcome.accepted


def test_altered_event_is_detected(archive, hotkey) -> None:
    manifest, state, signed = honest(archive, hotkey, [transfer("alice", "bob", 10)])
    original = signed.receipt.transactions[0]
    altered = TransactionResult(
        index=0,
        status=original.status,
        abort_code=original.abort_code,
        gas_used=original.gas_used,
        sequence_number=original.sequence_number,
        writes=original.writes,
        events=(EventRecord("0x1::coin::TransferEvent", {"from": "alice", "to": "carol", "amount": 10}),),
    )
    tampered = replace_receipt(signed.receipt, transactions=(altered,))
    outcome = Validator(archive).verify(craft(hotkey, manifest, tampered), manifest, state)
    assert any("events differ" in mismatch for mismatch in outcome.mismatches)


def test_altered_state_write_is_detected(archive, hotkey) -> None:
    manifest, state, signed = honest(archive, hotkey, [transfer("alice", "bob", 10)])
    original = signed.receipt.transactions[0]
    altered = TransactionResult(
        index=0,
        status=original.status,
        abort_code=original.abort_code,
        gas_used=original.gas_used,
        sequence_number=original.sequence_number,
        writes=(StateWrite("accounts/alice/balance", 999),),
        events=original.events,
    )
    tampered = replace_receipt(signed.receipt, transactions=(altered,))
    outcome = Validator(archive).verify(craft(hotkey, manifest, tampered), manifest, state)
    assert any("state writes differ" in mismatch for mismatch in outcome.mismatches)


def test_wrong_final_state_root_is_detected(archive, hotkey) -> None:
    manifest, state, signed = honest(archive, hotkey, [transfer("alice", "bob", 10)])
    tampered = replace_receipt(signed.receipt, final_state_root="ab" * 32)
    outcome = Validator(archive).verify(craft(hotkey, manifest, tampered), manifest, state)
    assert any("final state root" in mismatch for mismatch in outcome.mismatches)


def test_receipt_for_another_manifest_is_detected(archive, hotkey) -> None:
    manifest, state, signed = honest(archive, hotkey, [transfer("alice", "bob", 10)])
    other_manifest = compile_batch(chain(archive, state), [transfer("alice", "bob", 11)])
    outcome = Validator(archive).verify(signed, other_manifest, state)
    assert not outcome.accepted


def test_unsigned_receipt_is_detected(archive, hotkey) -> None:
    manifest, state, signed = honest(archive, hotkey, [transfer("alice", "bob", 10)])
    forger = Ed25519Hotkey.from_seed_hex("33" * 32)
    forged = SignedReceipt(
        input_digest=signed.input_digest,
        output_digest=signed.output_digest,
        hotkey=signed.hotkey,
        scheme=signed.scheme,
        signature=forger.sign(signed.message),
        receipt=signed.receipt,
    )
    outcome = Validator(archive).verify(forged, manifest, state)
    assert any("attestation" in mismatch for mismatch in outcome.mismatches)


def test_bounded_latency_utility_shape() -> None:
    assert bounded_latency_utility(1, 0, tau_ms=250, deadline_ms=1_000) == 1.0
    assert bounded_latency_utility(1, 250, tau_ms=250, deadline_ms=1_000) == 0.5
    assert bounded_latency_utility(1, 1_001, tau_ms=250, deadline_ms=1_000) == 0.0
    assert bounded_latency_utility(0, 1, tau_ms=250, deadline_ms=1_000) == 0.0
    assert bounded_latency_utility(1, -5, tau_ms=250, deadline_ms=1_000) == 1.0
    with pytest.raises(Exception):
        bounded_latency_utility(1, 1, tau_ms=0)


def test_score_carries_correctness_and_deadline(archive, hotkey) -> None:
    manifest, state, signed = honest(archive, hotkey, [transfer("alice", "bob", 10)])
    validator = Validator(archive, tau_ms=250, deadline_ms=100)
    outcome = validator.verify(signed, manifest, state)
    late = validator.score(outcome, 500, hotkey=signed.hotkey, profile="test", manifest_digest=manifest.digest)
    assert late.deadline_compliance == 0
    assert late.utility == 0.0
    on_time = validator.score(outcome, 50, hotkey=signed.hotkey, profile="test", manifest_digest=manifest.digest)
    assert on_time.utility == pytest.approx(250 / 300)


def test_evaluate_returns_a_batch_score(archive, hotkey) -> None:
    manifest, state, signed = honest(archive, hotkey, [transfer("alice", "bob", 10)])
    score = Validator(archive).evaluate(
        signed, manifest, profile="independent_transfers", latency_ms=12, state=state
    )
    assert score.correctness == 1
    assert 0 < score.utility <= 1


def test_workload_generator_is_deterministic(archive) -> None:
    first = WorkloadGenerator("aa" * 32).build("independent_transfers", 6)
    second = WorkloadGenerator("aa" * 32).build("independent_transfers", 6)
    third = WorkloadGenerator("bb" * 32).build("independent_transfers", 6)
    assert first.transactions == second.transactions
    assert first.parent_state_root == second.parent_state_root
    assert first.transactions != third.transactions


def test_rotate_seed_responds_to_round_and_block_hash() -> None:
    base = WorkloadGenerator.rotate_seed("aa" * 32, 1, "bb" * 32)
    assert base == WorkloadGenerator.rotate_seed("aa" * 32, 1, "bb" * 32)
    assert base != WorkloadGenerator.rotate_seed("aa" * 32, 2, "bb" * 32)
    assert base != WorkloadGenerator.rotate_seed("aa" * 32, 1, "cc" * 32)


@pytest.mark.parametrize("profile", PROFILES)
def test_every_profile_executes_and_verifies(archive, hotkey, profile) -> None:
    workload = WorkloadGenerator("cc" * 32).build(profile, 8)
    coordinator = chain(archive, workload.state)
    manifest = compile_batch(coordinator, list(workload.transactions))
    signed = Miner(archive, InProcessWorker(), hotkey).execute_batch(manifest, workload.state)
    outcome = Validator(archive).verify(signed, manifest, workload.state)
    assert outcome.accepted, outcome.mismatches


def test_policy_traps_produce_aborts(archive) -> None:
    workload = WorkloadGenerator("dd" * 32).build("policy_violation_traps", 5)
    coordinator = chain(archive, workload.state)
    manifest = compile_batch(coordinator, list(workload.transactions))
    receipt = ReferenceExecutor().execute(manifest, workload.state).receipt
    assert any(item.status == STATUS_ABORT for item in receipt.transactions)


def test_weights_normalize_to_the_u16_range() -> None:
    weights = Validator.normalize_weights({"a": 1.0, "b": 3.0})
    assert sum(weights.values()) == 65_535
    assert weights["b"] > weights["a"]


def test_weight_commit_reveal_round_trip(archive) -> None:
    validator = Validator(archive)
    commit = validator.commit_weights({"miner:1": 1.0, "miner:2": 2.0})
    revealed = validator.reveal_weights(commit.commitment)
    assert revealed["weights"] == commit.weights
    assert revealed["salt"] == commit.salt


def test_commitment_rejects_tampered_weights(archive) -> None:
    from ranvier.validator import WeightsCommit

    validator = Validator(archive)
    commit = validator.commit_weights({"miner:1": 1.0})
    validator._pending_commitments[commit.commitment] = WeightsCommit(
        salt=commit.salt,
        commitment=commit.commitment,
        weights={"miner:1": 1},
    )
    with pytest.raises(ValidatorError):
        validator.reveal_weights(commit.commitment)


def test_subtensor_client_receives_commit_then_reveal(archive) -> None:
    validator = Validator(archive)
    client = MockSubtensorClient()
    commit = validator.submit_weights(client, 7, {"miner:1": 1.0})
    assert client.commitments == [(7, commit.commitment)]
    assert client.reveals[0][0] == 7
    assert client.reveals[0][2] == commit.weights


def test_checkpoint_publisher_publishes_only_accepted_batches(archive, hotkey) -> None:
    manifest, state, signed = honest(archive, hotkey, [transfer("alice", "bob", 10)])
    validator = Validator(archive)
    accepted = validator.evaluate(
        signed, manifest, profile="independent_transfers", latency_ms=12, state=state
    )

    tampered = replace_receipt(signed.receipt, final_state_root="ab" * 32)
    rejected_signed = craft(hotkey, manifest, tampered)
    rejected = validator.evaluate(
        rejected_signed, manifest, profile="independent_transfers", latency_ms=12, state=state
    )
    assert not rejected.outcome.accepted

    client = MockSubtensorClient()
    publisher = CheckpointPublisher(archive, client, netuid=3)
    checkpoint, extrinsic = publisher.publish([accepted, rejected], epoch=1, height=1)
    assert len(checkpoint.entries) == 1
    assert checkpoint.entries[0].manifest_digest == manifest.digest
    assert checkpoint.entries[0].score_micro == int(round(accepted.utility * 1_000_000))
    assert checkpoint.state_root == signed.receipt.final_state_root
    assert client.checkpoints[0][0] == 3
    assert extrinsic.startswith("mock-checkpoint")
    assert archive.get_checkpoint(checkpoint.digest) == checkpoint


def test_evaluate_requires_a_validator_measured_latency(archive, hotkey) -> None:
    manifest, state, signed = honest(archive, hotkey, [transfer("alice", "bob", 10)])
    validator = Validator(archive)
    with pytest.raises(ValidationError):
        validator.evaluate(
            signed, manifest, profile="independent_transfers", latency_ms=None, state=state
        )
    score = validator.evaluate(
        signed, manifest, profile="independent_transfers", latency_ms=5, state=state
    )
    assert score.latency_ms == 5
    assert score.claimed_latency_ms == signed.latency_ms
    for invalid in (-1, True):
        with pytest.raises(ValidationError):
            validator.evaluate(signed, manifest, latency_ms=invalid, state=state)
