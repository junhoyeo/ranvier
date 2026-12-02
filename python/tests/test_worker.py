"""Worker client behaviour over the JSON line protocol."""

from __future__ import annotations

import pathlib
import sys

import pytest

from helpers import base_state, chain, compile_batch, transfer
from ranvier.worker import (
    InProcessWorker,
    SubprocessWorker,
    WorkerClient,
    WorkerError,
    WorkerProtocolError,
    WorkerTimeout,
    worker_from_env,
)

FAKE_WORKER = pathlib.Path(__file__).with_name("fake_worker.py")


def manifest_and_state(archive):
    state = base_state()
    coordinator = chain(archive, state)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    return manifest, state


def subprocess_worker(mode: str, timeout_s: float = 15.0) -> SubprocessWorker:
    import os

    env = dict(os.environ)
    env["RANVIER_FAKE_MODE"] = mode
    return SubprocessWorker(sys.executable, extra_args=[str(FAKE_WORKER)], timeout_s=timeout_s, env=env)


def test_in_process_worker_returns_bound_receipt(archive) -> None:
    manifest, state = manifest_and_state(archive)
    receipt = InProcessWorker().execute(manifest, state)
    assert receipt.manifest_digest == manifest.digest
    assert receipt.parent_state_root == manifest.parent_state_root


def test_subprocess_ping() -> None:
    with subprocess_worker("normal") as worker:
        assert worker.ping()["status"] == "ok"


def test_subprocess_execute_matches_in_process(archive) -> None:
    manifest, state = manifest_and_state(archive)
    expected = InProcessWorker().execute(manifest, state)
    with subprocess_worker("normal") as worker:
        observed = worker.execute(manifest, state, mode="both_comparison")
    assert observed.digest == expected.digest
    assert observed.final_state_root == expected.final_state_root


def test_subprocess_rejects_receipt_for_another_manifest(archive) -> None:
    manifest, state = manifest_and_state(archive)
    with subprocess_worker("wrong_manifest") as worker:
        with pytest.raises(WorkerProtocolError):
            worker.execute(manifest, state)


def test_subprocess_reports_a_crashed_worker(archive) -> None:
    manifest, state = manifest_and_state(archive)
    worker = subprocess_worker("crash", timeout_s=5)
    with pytest.raises(WorkerError):
        worker.execute(manifest, state)
    worker.close()


def test_subprocess_times_out_without_an_answer(archive) -> None:
    manifest, state = manifest_and_state(archive)
    worker = subprocess_worker("hang", timeout_s=0.5)
    with pytest.raises(WorkerTimeout):
        worker.execute(manifest, state)
    worker.close()


def test_corrupted_gas_is_delivered_to_the_caller_for_verification(archive) -> None:
    manifest, state = manifest_and_state(archive)
    honest = InProcessWorker().execute(manifest, state)
    with subprocess_worker("corrupt_gas") as worker:
        corrupt = worker.execute(manifest, state)
    assert corrupt.total_gas_used == honest.total_gas_used + len(honest.transactions)
    assert corrupt.digest != honest.digest


def test_worker_from_env_falls_back_to_in_process(monkeypatch) -> None:
    monkeypatch.delenv("RANVIER_WORKER_BIN", raising=False)
    assert isinstance(worker_from_env(), InProcessWorker)


def test_worker_from_env_uses_the_binary(monkeypatch) -> None:
    monkeypatch.setenv("RANVIER_WORKER_BIN", sys.executable)
    worker = worker_from_env()
    assert isinstance(worker, SubprocessWorker)
    worker.close()
