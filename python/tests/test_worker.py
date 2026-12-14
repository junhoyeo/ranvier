"""Worker client behaviour over the production Rust JSON-RPC process."""

from __future__ import annotations

from dataclasses import replace
import json
import os
import queue
import signal
import threading
from unittest.mock import Mock, call

import pytest

from helpers import base_state, chain, compile_batch, transfer
from ranvier.models import MAX_SAFE_INTEGER, ValidationError
from ranvier.state import ABORT_CODE, state_root
from ranvier.worker import InProcessWorker, SubprocessWorker, WorkerError, WorkerTimeout, worker_from_env


def manifest_and_state(archive):
    state = base_state()
    coordinator = chain(archive, state)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    return manifest, state


def test_in_process_worker_returns_bound_receipt(archive) -> None:
    manifest, state = manifest_and_state(archive)
    receipt = InProcessWorker().execute(manifest, state)
    assert receipt.manifest_digest == manifest.digest
    assert receipt.parent_state_root == manifest.parent_state_root


@pytest.mark.parametrize("mode", ["sequential_only", "parallel_only", "both_comparison"])
def test_rust_reference_worker_matches_python_reference(archive, worker_binary, mode) -> None:
    manifest, state = manifest_and_state(archive)
    expected = InProcessWorker().execute(manifest, state)
    with SubprocessWorker(worker_binary) as worker:
        health = worker.ping()
        assert health["status"] == "ok"
        observed = worker.execute(manifest, state, mode=mode)
        assert (health["backend"], health["backend_version"]) == (observed.worker_name, observed.worker_version)
    assert observed.digest == expected.digest
    assert observed.final_state_root == expected.final_state_root


@pytest.mark.parametrize("section, entry", [
    ("accounts", {}),
    ("accounts", {"balance": True}),
    ("accounts", {"balance": -1}),
    ("sequences", "0"),
    ("sequences", -1),
    ("capabilities", []),
    ("capabilities", {"revoked": 0}),
    ("capabilities", {"agent": 7}),
    ("capabilities", {"expires_at": "10"}),
    ("capabilities", {"budget_spent": -1}),
    ("capabilities", {"allowed_recipients": "alice"}),
    ("capabilities", {"allowed_recipients": [False]}),
    ("capabilities", {"nonces": [True]}),
])
def test_reference_engines_validate_unused_snapshot_entries(archive, worker_binary, section, entry) -> None:
    manifest, state = manifest_and_state(archive)
    state[section]["unused"] = entry
    manifest = replace(manifest, parent_state_root=state_root(state))
    with pytest.raises(ValidationError, match=section):
        InProcessWorker().execute(manifest, state)
    with SubprocessWorker(worker_binary) as worker, pytest.raises(WorkerError, match=section):
        worker.execute(manifest, state)


def test_reference_engines_keep_extensions_and_optional_capability_fields(archive, worker_binary) -> None:
    manifest, state = manifest_and_state(archive)
    state["accounts"]["unused"] = {"balance": MAX_SAFE_INTEGER, "label": ["legacy", None]}
    state["sequences"]["unused"] = MAX_SAFE_INTEGER
    state["capabilities"]["partial"] = {"owner": {"label": "opaque"}, "extension": False}
    state["objects"]["note"] = ["free-form data", {"value": "text"}]
    manifest = replace(manifest, parent_state_root=state_root(state))
    expected = InProcessWorker().execute(manifest, state)
    with SubprocessWorker(worker_binary) as worker:
        observed = worker.execute(manifest, state)
    assert observed.digest == expected.digest
    assert observed.parent_state_root == state_root(state)


@pytest.mark.parametrize("entry", [None, {}, "plain data", {"value": "1"}, {"value": True}])
def test_hot_update_needs_an_integer_counter_in_both_engines(archive, worker_binary, entry) -> None:
    state = base_state()
    state["objects"]["note"] = entry
    manifest = compile_batch(chain(archive, state), [{
        "sender": "alice", "sequence_number": 0, "payload": {"kind": "hot_update", "object": "note", "delta": 1},
    }])
    expected = InProcessWorker().execute(manifest, state)
    with SubprocessWorker(worker_binary) as worker:
        observed = worker.execute(manifest, state)
    assert observed.digest == expected.digest
    assert observed.transactions[0].abort_code == ABORT_CODE["UNKNOWN_ACCOUNT"]
    assert observed.final_state_root == manifest.parent_state_root


def test_subprocess_propagates_error_and_can_serve_next_request(archive, worker_binary) -> None:
    manifest, state = manifest_and_state(archive)
    with SubprocessWorker(worker_binary) as worker:
        process = worker._process
        assert process is not None
        with pytest.raises(WorkerError):
            worker.execute(manifest, state, mode="unsupported")
        assert worker._process is process and process.poll() is None  # a healthy error reply keeps the child
        assert worker.execute(manifest, state).manifest_digest == manifest.digest
        assert worker._process is process


def test_client_restarts_a_terminated_worker(worker_binary) -> None:
    with SubprocessWorker(worker_binary) as worker:
        assert worker.ping()["status"] == "ok"
        process = worker._process
        assert process is not None
        process.kill()
        process.wait()
        assert worker.ping()["status"] == "ok"
        assert worker._process is not process


@pytest.mark.skipif(not hasattr(signal, "SIGSTOP"), reason="requires POSIX process suspension")
def test_stopped_subprocess_worker_times_out(worker_binary) -> None:
    with SubprocessWorker(worker_binary, timeout_s=0.5) as worker:
        assert worker.ping()["status"] == "ok"
        stopped = worker._process
        assert stopped is not None
        os.kill(stopped.pid, signal.SIGSTOP)
        with pytest.raises(WorkerTimeout):
            worker.ping()
        assert stopped.returncode == -signal.SIGKILL  # killed and reaped, not asked to shut down
        assert worker._process is None
        assert worker.ping()["status"] == "ok"  # the next request starts a fresh child
        assert worker._process is not stopped


def test_worker_from_env_falls_back_to_in_process(monkeypatch) -> None:
    monkeypatch.delenv("RANVIER_WORKER_BIN", raising=False)
    assert isinstance(worker_from_env(), InProcessWorker)


def test_worker_from_env_runs_the_configured_worker(monkeypatch, worker_binary) -> None:
    monkeypatch.setenv("RANVIER_WORKER_BIN", str(worker_binary))
    with worker_from_env() as worker:
        assert isinstance(worker, SubprocessWorker)
        assert worker.ping()["status"] == "ok"


@pytest.mark.parametrize("interrupted", [False, True], ids=["deadline", "caller_interrupt"])
def test_incomplete_request_write_retires_child(monkeypatch, interrupted) -> None:
    entered, released = threading.Event(), threading.Event()
    child = Mock()
    child.poll.return_value = None

    def write(frame: bytes) -> None:
        entered.set()
        if not released.wait(timeout=5):  # independent test guard
            raise AssertionError("timed-out child was not retired")
        raise BrokenPipeError

    def kill() -> None:
        assert entered.wait(timeout=5)
        released.set()  # a direct child's termination releases its blocked writer

    child.stdin.write.side_effect = write
    child.kill.side_effect = kill
    worker = SubprocessWorker("unused", timeout_s=0.2)
    worker._process = child
    if interrupted:
        def interrupt_wait(_queue, timeout):
            assert entered.wait(timeout=5)
            raise KeyboardInterrupt

        monkeypatch.setattr(queue.Queue, "get", interrupt_wait)
    try:
        with pytest.raises(KeyboardInterrupt if interrupted else WorkerTimeout):
            worker.ping()
    finally:
        released.set()
    assert worker._process is None
    child.stdin.write.assert_called_once()  # no shutdown write or replay after expiry
    assert json.loads(child.stdin.write.call_args.args[0])["method"] == "ping"
    child.assert_has_calls([call.kill(), call.wait(), call.stdin.close(), call.stdout.close()])
