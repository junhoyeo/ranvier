"""End to end flow: workload, coordinator, miner over HTTP, validator, checkpoint."""

from __future__ import annotations

import time

from ranvier import (
    CheckpointPublisher,
    Ed25519Hotkey,
    InProcessWorker,
    Miner,
    MockSubtensorClient,
    SignedHttpClient,
    SignedHttpServer,
    Validator,
    WorkloadGenerator,
    state_root,
)
from ranvier.coordinator import Coordinator
from ranvier.miner import SignedReceipt, attestation_message
from ranvier.models import (
    ResultReceipt,
    StateWrite,
    STATUS_ABORT,
    STATUS_SUCCESS,
    TransactionResult,
)


def test_full_pipeline_over_http(archive) -> None:
    workload = WorkloadGenerator("ee" * 32).build("shared_budget_contention", 6)
    coordinator = Coordinator(archive, InProcessWorker())
    coordinator.initialize(workload.state)
    manifest = coordinator.compile_manifest(
        list(workload.transactions),
        height=1,
        block_hash="ab" * 32,
        timestamp_secs=1_800_000_000,
    )
    assert manifest.parent_state_root == state_root(workload.state)

    hotkey = Ed25519Hotkey.from_seed_hex("44" * 32)
    miner = Miner(archive, InProcessWorker(), hotkey)
    caller = Ed25519Hotkey()
    with SignedHttpServer(miner, authorized_callers={caller.public_key_hex(): caller.scheme}) as server:
        client = SignedHttpClient(server.url, caller=caller, expected_hotkey=hotkey.public_key_hex(), expected_scheme=hotkey.scheme)
        start = time.perf_counter_ns()
        signed = client.execute_batch(manifest, workload.state)
        elapsed_ms = (time.perf_counter_ns() - start) // 1_000_000

    assert signed.verify()
    assert signed.input_digest == manifest.digest
    assert signed.receipt.manifest_digest == manifest.digest

    validator = Validator(archive)
    outcome = validator.verify(signed, manifest, workload.state)
    assert outcome.accepted, outcome.mismatches

    score = validator.score(
        outcome,
        elapsed_ms,
        hotkey=signed.hotkey,
        profile="shared_budget_contention",
        manifest_digest=manifest.digest,
    )
    subtensor = MockSubtensorClient()
    checkpoint, extrinsic = CheckpointPublisher(archive, subtensor, netuid=1).publish(
        [score], epoch=0, height=1
    )
    assert len(checkpoint.entries) == 1
    assert extrinsic.startswith("mock-checkpoint")

    submission = coordinator.submit(manifest)
    assert submission.committed
    assert coordinator.head.state_root == signed.receipt.final_state_root
    assert coordinator.head.receipt_digest == signed.receipt.digest
    assert archive.verify() >= 4


def test_two_batches_chain_through_parent_roots(archive) -> None:
    coordinator = Coordinator(archive, InProcessWorker())
    coordinator.initialize()
    first = coordinator.compile_manifest(
        [
            {
                "sender": "acct:00",
                "sequence_number": 0,
                "payload": {"kind": "transfer", "to": "acct:01", "amount": 10},
            }
        ],
        height=1,
        block_hash="ab" * 32,
        timestamp_secs=1_000,
    )
    first_submission = coordinator.submit(first)
    assert coordinator.head.height == 1

    second = coordinator.compile_manifest(
        [
            {
                "sender": "acct:01",
                "sequence_number": 0,
                "payload": {"kind": "transfer", "to": "acct:02", "amount": 5},
            }
        ],
        height=2,
        block_hash="cd" * 32,
        timestamp_secs=1_001,
        round=1,
    )
    assert second.parent_state_root == first_submission.receipt.final_state_root
    second_submission = coordinator.submit(second)
    head = coordinator.head
    assert head.height == 2
    assert head.parent_state_root == first_submission.receipt.final_state_root
    assert head.state_root == second_submission.receipt.final_state_root


def test_a_malicious_miner_earns_zero(archive) -> None:
    workload = WorkloadGenerator("ff" * 32).build("policy_violation_traps", 5)
    coordinator = Coordinator(archive, InProcessWorker())
    coordinator.initialize(workload.state)
    manifest = coordinator.compile_manifest(
        list(workload.transactions),
        height=1,
        block_hash="ab" * 32,
        timestamp_secs=1_800_000_000,
    )
    hotkey = Ed25519Hotkey.from_seed_hex("55" * 32)
    honest = Miner(archive, InProcessWorker(), hotkey).execute_batch(manifest, workload.state)
    assert any(item.status == STATUS_ABORT for item in honest.receipt.transactions)

    forged_results = []
    for item in honest.receipt.transactions:
        if item.status == STATUS_ABORT:
            forged_results.append(
                TransactionResult(
                    index=item.index,
                    status=STATUS_SUCCESS,
                    abort_code=None,
                    gas_used=item.gas_used,
                    sequence_number=item.sequence_number + 1,
                    writes=(StateWrite("accounts/acct:01/balance", 1),),
                    events=(),
                )
            )
        else:
            forged_results.append(item)
    forged_receipt = ResultReceipt(
        manifest_digest=honest.receipt.manifest_digest,
        parent_state_root=honest.receipt.parent_state_root,
        final_state_root=honest.receipt.final_state_root,
        mode=honest.receipt.mode,
        worker_name=honest.receipt.worker_name,
        worker_version=honest.receipt.worker_version,
        transactions=tuple(forged_results),
        total_gas_used=sum(item.gas_used for item in forged_results),
    )
    forged = SignedReceipt(
        input_digest=manifest.digest,
        output_digest=forged_receipt.digest,
        hotkey=hotkey.public_key_hex(),
        scheme=hotkey.scheme,
        signature=hotkey.sign(attestation_message(manifest.digest, forged_receipt.digest)),
        receipt=forged_receipt,
        latency_ms=1,
    )
    validator = Validator(archive)
    outcome = validator.verify(forged, manifest, workload.state)
    assert not outcome.accepted
    score = validator.score(
        outcome,
        1,
        hotkey=forged.hotkey,
        profile="policy_violation_traps",
        manifest_digest=manifest.digest,
    )
    assert score.utility == 0.0
    assert score.correctness == 0
