"""Coordinator ordering, idempotency, conflict detection, and head atomicity."""

from __future__ import annotations

import json
import multiprocessing
import os
from dataclasses import replace

import pytest

from helpers import base_state, chain, compile_batch, transfer
from ranvier import (
    ConflictError,
    ContentAddressedArchive,
    Coordinator,
    GasParameters,
    InputManifest,
    InProcessWorker,
    ValidationError,
)
from ranvier.coordinator import CoordinatorError, StaleManifestError


class CountingWorker(InProcessWorker):
    def __init__(self) -> None:
        super().__init__()
        self.calls = 0

    def execute(self, manifest, state, mode="sequential_only"):
        self.calls += 1
        return super().execute(manifest, state, mode)


def test_genesis_initializes_head_once(archive) -> None:
    coordinator = chain(archive)
    head = coordinator.head
    assert head.height == 0
    assert head.receipt_digest == "0" * 64
    again = coordinator.initialize(base_state())
    assert again == head


def test_head_file_is_canonical_json(archive) -> None:
    chain(archive)
    body = archive.root.joinpath("head.json").read_bytes()
    assert body == json.dumps(json.loads(body), sort_keys=True, separators=(",", ":")).encode()


def test_compile_manifest_assigns_positions(archive) -> None:
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10), transfer("bob", "carol", 5, 0)])
    assert [transaction.index for transaction in manifest.transactions] == [0, 1]
    assert manifest.parent_state_root == coordinator.head.state_root


def test_compile_manifest_rejects_a_mismatched_index(archive) -> None:
    coordinator = chain(archive)
    with pytest.raises(ValidationError):
        coordinator.compile_manifest(
            [{"index": 2, "sender": "alice", "sequence_number": 0, "payload": {"kind": "transfer"}}],
            height=1,
            block_hash="ab" * 32,
            timestamp_secs=1,
        )


def test_submit_advances_the_canonical_head(archive) -> None:
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    submission = coordinator.submit(manifest)
    assert submission.committed
    head = coordinator.head
    assert head.height == 1
    assert head.state_root == submission.receipt.final_state_root
    assert head.receipt_digest == submission.receipt_digest
    assert head.parent_state_root == manifest.parent_state_root
    assert archive.get_state(head.state_root)["accounts"]["bob"]["balance"] == 510


def test_retry_returns_the_stored_receipt_without_re_executing(archive) -> None:
    worker = CountingWorker()
    coordinator = Coordinator(archive, worker)
    coordinator.initialize(base_state())
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    first = coordinator.submit(manifest)
    second = coordinator.submit(manifest)
    assert worker.calls == 1
    assert second.replayed
    assert second.receipt_digest == first.receipt_digest
    assert coordinator.head.height == 1


def test_reusing_a_request_key_for_new_terms_is_a_conflict(archive) -> None:
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    coordinator.submit(manifest)
    repriced = InputManifest(
        network_domain=manifest.network_domain,
        epoch=manifest.epoch,
        round=manifest.round,
        parent_state_root=manifest.parent_state_root,
        gas_parameters=GasParameters(max_gas_per_tx=1, gas_unit_price=1),
        vm=manifest.vm,
        policy_module=manifest.policy_module,
        block_context=manifest.block_context,
        transactions=manifest.transactions,
    )
    assert coordinator.request_key(repriced).key == coordinator.request_key(manifest).key
    with pytest.raises(ConflictError):
        coordinator.submit(repriced)


def test_manifest_built_on_an_old_head_is_rejected(archive) -> None:
    coordinator = chain(archive)
    first = compile_batch(coordinator, [transfer("alice", "bob", 1)])
    second = compile_batch(coordinator, [transfer("alice", "carol", 1)], height=2)
    coordinator.submit(first)
    with pytest.raises(StaleManifestError):
        coordinator.submit(second)


def test_epoch_mismatch_is_rejected(archive) -> None:
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 1)])
    stale_epoch = InputManifest(
        network_domain=manifest.network_domain,
        epoch=manifest.epoch + 1,
        round=manifest.round,
        parent_state_root=manifest.parent_state_root,
        gas_parameters=manifest.gas_parameters,
        vm=manifest.vm,
        policy_module=manifest.policy_module,
        block_context=manifest.block_context,
        transactions=manifest.transactions,
    )
    with pytest.raises(CoordinatorError):
        coordinator.submit(stale_epoch)


def test_head_is_not_advanced_when_the_write_fails(archive, monkeypatch) -> None:
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 1)])
    before = coordinator.head

    def explode(head):
        raise OSError("simulated crash before the head replacement")

    monkeypatch.setattr(coordinator, "_write_head", explode)
    with pytest.raises(OSError):
        coordinator.submit(manifest)
    assert coordinator.head == before
    assert not (archive.root / "idempotency").exists()

    monkeypatch.undo()
    submission = coordinator.submit(manifest)
    assert submission.committed
    assert coordinator.head.height == before.height + 1


def test_coordinator_serial_baseline_matches_the_worker(archive) -> None:
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10), transfer("bob", "carol", 5)])
    baseline = coordinator.run_baseline(manifest)
    assert baseline.mode == "sequential_only"
    assert baseline.worker_name == manifest.vm.name
    submission = coordinator.submit(manifest)
    assert submission.receipt.final_state_root == baseline.final_state_root
    assert submission.receipt.total_gas_used == baseline.total_gas_used


def test_receipt_writes_must_reproduce_the_final_state_root(archive) -> None:
    class TamperingWorker(InProcessWorker):
        def execute(self, manifest, state, mode="sequential_only"):
            receipt = super().execute(manifest, state, mode)
            return type(receipt)(
                manifest_digest=receipt.manifest_digest,
                parent_state_root=receipt.parent_state_root,
                final_state_root="ff" * 32,
                mode=receipt.mode,
                worker_name=receipt.worker_name,
                worker_version=receipt.worker_version,
                transactions=receipt.transactions,
                total_gas_used=receipt.total_gas_used,
            )

    coordinator = Coordinator(archive, TamperingWorker())
    coordinator.initialize(base_state())
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 1)])
    with pytest.raises(CoordinatorError):
        coordinator.submit(manifest)
    assert coordinator.head.height == 0


def test_submit_supports_both_comparison_mode(archive) -> None:
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    submission = coordinator.submit(manifest, mode="both_comparison")
    assert submission.receipt.mode == "sequential_only"
    assert submission.receipt.final_state_root == coordinator.head.state_root


def _exit_after_publish(root, manifest_digest):
    archive = ContentAddressedArchive(root)
    coordinator = Coordinator(archive)
    write_head = coordinator._write_head

    def crash(head):
        write_head(head)
        os._exit(17)

    coordinator._write_head = crash
    coordinator.submit(archive.get_manifest(manifest_digest))


@pytest.mark.parametrize("transactions", [[], [transfer("alice", "bob", 1)]])
def test_published_commit_survives_process_exit_and_later_heads(archive, transactions) -> None:
    coordinator = chain(archive)
    original = compile_batch(coordinator, transactions)
    process = multiprocessing.get_context("spawn").Process(
        target=_exit_after_publish, args=(archive.root, original.digest)
    )
    process.start()
    process.join(10)
    assert process.exitcode == 17

    worker = CountingWorker()
    recovered = Coordinator(archive, worker)
    published = recovered.head
    replay = recovered.submit(original)
    assert replay.committed and replay.replayed
    assert replay.receipt_digest == published.receipt_digest
    assert recovered.head == published
    assert published.height == 1
    assert worker.calls == 0

    later = compile_batch(recovered, [transfer("bob", "carol", 1)], height=2)
    recovered.submit(later)
    assert recovered.head.state_root != published.state_root
    assert recovered.submit(original) == replay
    with pytest.raises(ConflictError):
        recovered.submit(replace(original, gas_parameters=GasParameters(max_gas_per_tx=1, gas_unit_price=1)))
    assert worker.calls == 1
    assert recovered.head.height == 2


def _race_submit(root, digest, barrier, outcomes):
    archive = ContentAddressedArchive(root)
    coordinator = Coordinator(archive)
    manifest = archive.get_manifest(digest)
    barrier.wait(timeout=10)
    try:
        submission = coordinator.submit(manifest)
    except StaleManifestError:
        outcomes.put(("stale", None))
    else:
        outcomes.put(("replayed" if submission.replayed else "committed", submission.receipt_digest))


@pytest.mark.parametrize("retry", [False, True])
def test_processes_submitting_to_one_archive(archive, retry) -> None:
    coordinator = chain(archive)
    first = compile_batch(coordinator, [transfer("alice", "bob", 1)])
    second = first if retry else compile_batch(coordinator, [transfer("alice", "carol", 1)])
    ctx = multiprocessing.get_context("spawn")
    barrier, outcomes = ctx.Barrier(2), ctx.Queue()
    writers = [
        ctx.Process(target=_race_submit, args=(archive.root, manifest.digest, barrier, outcomes))
        for manifest in (first, second)
    ]
    for writer in writers:
        writer.start()
    for writer in writers:
        writer.join(15)
        assert writer.exitcode == 0
    results = dict(outcomes.get(timeout=1) for _ in writers)
    assert set(results) == {"committed", "replayed" if retry else "stale"}
    assert coordinator.head.height == 1
    assert results["committed"] == coordinator.head.receipt_digest
    if retry:
        assert results["replayed"] == results["committed"]


def test_failed_later_head_publication_keeps_previous_request(archive, monkeypatch) -> None:
    coordinator = chain(archive)
    first = compile_batch(coordinator, [transfer("alice", "bob", 1)])
    accepted = coordinator.submit(first)
    second = compile_batch(coordinator, [transfer("bob", "carol", 1)], height=2)

    def fail(head):
        raise OSError("interrupted after indexing the previous head")

    with monkeypatch.context() as patch:
        patch.setattr(coordinator, "_write_head", fail)
        with pytest.raises(OSError):
            coordinator.submit(second)
    recovered = Coordinator(archive)
    assert recovered.submit(first) == replace(accepted, replayed=True)
    assert recovered.head.height == 1
    assert not recovered.submit(second).replayed
    assert recovered.head.height == 2
