"""Coordinator ordering, idempotency, conflict detection, and head atomicity."""

from __future__ import annotations

import json
import multiprocessing
import threading
from dataclasses import replace

import pytest

from helpers import base_state, chain, compile_batch, transfer
from ranvier import (
    ConflictError,
    ContentAddressedArchive,
    Coordinator,
    GasParameters,
    InputManifest,
    ValidationError,
)
from ranvier.coordinator import CoordinatorError, StaleManifestError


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
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    first = coordinator.submit(manifest)
    # Replay needs only the archived receipt, not the original execution snapshot.
    archive.path_for(manifest.parent_state_root).unlink()
    second = coordinator.submit(manifest)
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


def test_head_is_not_advanced_when_the_write_fails(archive) -> None:
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 1)])
    before = coordinator.head

    marker_dir = archive.root / "index" / "receipt"
    marker_dir.touch()
    with pytest.raises(OSError):
        coordinator.submit(manifest)
    assert coordinator.head == before
    assert not (archive.root / "idempotency").exists()

    marker_dir.unlink()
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
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 1)])
    receipt = coordinator.run_baseline(manifest)
    with pytest.raises(CoordinatorError):
        coordinator._verified_state(manifest, coordinator.state(), replace(receipt, final_state_root="ff" * 32))
    assert coordinator.head.height == 0


def test_submit_supports_both_comparison_mode(archive) -> None:
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    submission = coordinator.submit(manifest, mode="both_comparison")
    assert submission.receipt.mode == "sequential_only"
    assert submission.receipt.final_state_root == coordinator.head.state_root


@pytest.mark.parametrize("transactions", [[], [transfer("alice", "bob", 1)]])
def test_published_commit_survives_index_write_failure_and_later_heads(archive, transactions) -> None:
    coordinator = chain(archive)
    original = compile_batch(coordinator, transactions)
    # Fail after publishing head.json but before persisting the idempotency file.
    key_dir = archive.root / "idempotency"
    key_dir.touch()
    with pytest.raises(FileExistsError):
        coordinator.submit(original)
    key_dir.unlink()
    recovered = Coordinator(ContentAddressedArchive(archive.root))
    published = recovered.head
    replay = recovered.submit(original)
    assert replay.committed and replay.replayed
    assert replay.receipt_digest == published.receipt_digest
    assert recovered.head == published
    assert published.height == 1

    later = compile_batch(recovered, [transfer("bob", "carol", 1)], height=2)
    recovered.submit(later)
    assert recovered.head.state_root != published.state_root
    assert recovered.submit(original) == replay
    with pytest.raises(ConflictError):
        recovered.submit(replace(original, gas_parameters=GasParameters(max_gas_per_tx=1, gas_unit_price=1)))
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


def test_legacy_direct_submit_with_intact_request_record_can_advance(archive) -> None:
    coordinator = chain(archive)
    first = compile_batch(coordinator, [transfer("alice", "bob", 1)])
    accepted = coordinator.submit(first)
    archive.path_for(first.digest).unlink()  # pre-upgrade direct submissions lacked this blob
    second = compile_batch(coordinator, [transfer("bob", "carol", 1)], height=2)
    recovered = Coordinator(ContentAddressedArchive(archive.root))
    assert recovered.submit(second).committed
    assert recovered.submit(first) == replace(accepted, replayed=True)
    assert recovered.head.height == 2


def test_two_submissions_from_one_parent_commit_exactly_once(archive) -> None:
    coordinator = chain(archive)
    state = base_state()
    parent = coordinator.head.state_root
    results: list[object] = []
    barrier = threading.Barrier(2)

    def submit_first() -> None:
        manifest = coordinator.compile_manifest(
            [transfer("alice", "bob", 10)],
            height=1,
            block_hash="ab" * 32,
            timestamp_secs=1_000,
            round=0,
            parent_state_root=parent,
        )
        barrier.wait()
        try:
            results.append(coordinator.submit(manifest))
        except StaleManifestError as error:
            results.append(error)

    def submit_second() -> None:
        manifest = coordinator.compile_manifest(
            [transfer("alice", "carol", 20)],
            height=1,
            block_hash="ab" * 32,
            timestamp_secs=1_000,
            round=0,
            parent_state_root=parent,
        )
        barrier.wait()
        try:
            results.append(coordinator.submit(manifest))
        except StaleManifestError as error:
            results.append(error)

    threads = [threading.Thread(target=submit_first), threading.Thread(target=submit_second)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    committed = [item for item in results if hasattr(item, "committed") and item.committed]
    stale = [item for item in results if isinstance(item, StaleManifestError)]
    assert len(committed) == 1, "exactly one submission owns the parent root"
    assert len(stale) == 1
    assert coordinator.head.height == 1, "the head advanced once"
    assert state


def test_a_crash_between_head_and_idempotency_is_repaired(archive) -> None:
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    first = coordinator.submit(manifest)
    key = coordinator.request_key(manifest)
    coordinator._idempotency_path(key.key).unlink()
    retry = coordinator.submit(manifest)
    assert retry.replayed is True
    assert retry.committed is True
    assert retry.receipt_digest == first.receipt_digest
    assert coordinator.head.height == 1
    record = json.loads(coordinator._idempotency_path(key.key).read_text(encoding="utf-8"))
    assert record["recovered"] is True
    assert record["receipt_digest"] == first.receipt_digest


def test_a_manifest_authored_against_an_old_parent_is_still_stale(archive) -> None:
    coordinator = chain(archive)
    parent = coordinator.head.state_root
    first = coordinator.compile_manifest(
        [transfer("alice", "bob", 10)],
        height=1,
        block_hash="ab" * 32,
        timestamp_secs=1_000,
        round=0,
        parent_state_root=parent,
    )
    coordinator.submit(first)
    other = coordinator.compile_manifest(
        [transfer("alice", "bob", 11)],
        height=2,
        block_hash="ab" * 32,
        timestamp_secs=1_000,
        round=0,
        parent_state_root=parent,
    )
    with pytest.raises(StaleManifestError):
        coordinator.submit(other)
