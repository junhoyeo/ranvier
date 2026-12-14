"""Worker client behaviour over the production Rust JSON-RPC process."""

from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import signal
import subprocess

import pytest

from helpers import base_state, chain, compile_batch, transfer
from ranvier.models import MAX_SAFE_INTEGER, ValidationError
from ranvier.state import ABORT_CODE, state_root
from ranvier.worker import InProcessWorker, SubprocessWorker, WorkerError, WorkerTimeout, worker_from_env


@pytest.fixture(scope="session")
def worker_binary() -> Path:
    build = subprocess.run(
        ["cargo", "build", "--locked", "--bin", "ranvier-worker", "--message-format=json-render-diagnostics"],
        cwd=Path(__file__).resolve().parents[2],
        check=True, stdout=subprocess.PIPE, text=True,
    )
    for line in build.stdout.splitlines():
        artifact = json.loads(line)
        if (artifact.get("reason") == "compiler-artifact" and artifact["target"]["name"] == "ranvier-worker"
                and artifact.get("executable")):
            return Path(artifact["executable"])
    pytest.fail("Cargo did not report the ranvier-worker executable")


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
        with pytest.raises(WorkerError):
            worker.execute(manifest, state, mode="unsupported")
        assert worker.execute(manifest, state).manifest_digest == manifest.digest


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
        assert worker._process is not None
        os.kill(worker._process.pid, signal.SIGSTOP)
        with pytest.raises(WorkerTimeout):
            worker.ping()


def test_worker_from_env_falls_back_to_in_process(monkeypatch) -> None:
    monkeypatch.delenv("RANVIER_WORKER_BIN", raising=False)
    assert isinstance(worker_from_env(), InProcessWorker)


def test_worker_from_env_runs_the_configured_worker(monkeypatch, worker_binary) -> None:
    monkeypatch.setenv("RANVIER_WORKER_BIN", str(worker_binary))
    with worker_from_env() as worker:
        assert isinstance(worker, SubprocessWorker)
        assert worker.ping()["status"] == "ok"
