"""Execution worker clients.

The execution worker is an isolated process. Miners and validators talk to it with
newline delimited JSON-RPC over stdin and stdout, so no memory unsafe binding is
loaded into the Python orchestration layer and a crashed worker can be restarted
without losing the coordination state.

Two clients implement the same interface:

``InProcessWorker``
    Runs the deterministic reference executor inside this interpreter. Used by
    tests, by the coordinator baseline, and as a fallback on machines without a
    compiled worker binary.

``SubprocessWorker``
    Speaks JSON-RPC to the configured binary. The bundled ``ranvier-worker``
    runs the Rust reference executor; ``ping()`` reports its configured backend
    name and version separately from the worker package version. The native
    signed Aptos service uses a different interface. Client selection is not
    evidence of native execution.
"""

from __future__ import annotations

import os
import queue
import subprocess
import threading
import time
from typing import Any, BinaryIO, Mapping, Protocol, Sequence

from .models import (
    CanonicalizationError,
    InputManifest,
    ResultReceipt,
    ValidationError,
    canonical_json,
    parse_reference_json,
)
from .state import ReferenceExecutor, snapshot_state

__all__ = [
    "PROTOCOL_VERSION",
    "WorkerClient",
    "WorkerError",
    "WorkerProtocolError",
    "WorkerTimeout",
    "InProcessWorker",
    "SubprocessWorker",
    "worker_from_env",
]

PROTOCOL_VERSION = 1


class WorkerError(Exception):
    """Raised when a worker cannot complete a request."""


class WorkerProtocolError(WorkerError):
    """Raised when a worker response violates the wire protocol."""


class WorkerTimeout(WorkerError):
    """Raised when a worker does not answer within the deadline."""


class WorkerClient(Protocol):
    name: str

    def execute(self, manifest: InputManifest, state: Mapping[str, Any], mode: str = "sequential_only") -> ResultReceipt:
        ...


class InProcessWorker:
    """Reference executor behind the worker client interface."""

    name = "ranvier-reference"

    def __init__(self, executor: ReferenceExecutor | None = None) -> None:
        self._executor = executor or ReferenceExecutor()

    def execute(
        self,
        manifest: InputManifest,
        state: Mapping[str, Any],
        mode: str = "sequential_only",
    ) -> ResultReceipt:
        return self._executor.execute(manifest, snapshot_state(state), mode=mode).receipt


def _close_pipe(stream: BinaryIO | None) -> None:
    if stream is not None:
        try:
            stream.close()
        except OSError:
            pass  # The child may already have closed its end.


class SubprocessWorker:
    """Line delimited JSON-RPC client for the compiled execution worker."""

    name = "ranvier-worker-subprocess"

    def __init__(
        self,
        binary: str | os.PathLike[str],
        mode: str = "both_comparison",
        timeout_s: float = 60.0,
        extra_args: Sequence[str] = (),
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.binary = str(binary)
        self.mode = mode
        self.timeout_s = timeout_s
        self.extra_args = list(extra_args)
        self._env = dict(os.environ if env is None else env)
        self._process: subprocess.Popen[bytes] | None = None
        self._counter = 0
        self._lock = threading.Lock()

    # -- lifecycle ----------------------------------------------------------

    def _start(self) -> subprocess.Popen[bytes]:
        if self._process is not None:
            if self._process.poll() is None:
                return self._process
            self._abort(self._process)  # Reap and release the previous worker's pipes.
        self._process = subprocess.Popen(
            [self.binary, *self.extra_args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            env=self._env,
        )
        return self._process

    def _abort(self, process: subprocess.Popen[bytes], io_thread: threading.Thread | None = None) -> None:
        """Retire the direct child under the request lock. Never replay its request."""
        self._process = None
        if process.poll() is None:
            process.kill()
        process.wait()
        if io_thread is not None and io_thread.is_alive():
            io_thread.join()  # The direct worker's pipe ends are closed now.
        _close_pipe(process.stdin)
        _close_pipe(process.stdout)

    def close(self) -> None:
        with self._lock:
            process = self._process
            if process is None:
                return
            # EOF is a graceful shutdown for the idle reference worker.
            _close_pipe(process.stdin)
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self._abort(process)
            else:
                self._process = None
                _close_pipe(process.stdout)

    def __enter__(self) -> "SubprocessWorker":
        with self._lock:
            self._start()
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    # -- protocol -----------------------------------------------------------

    def _request(self, method: str, params: Mapping[str, Any]) -> dict[str, Any]:
        with self._lock:
            process = self._start()
            self._counter += 1
            identifier = self._counter
            envelope = {
                "jsonrpc": "2.0",
                "protocol": PROTOCOL_VERSION,
                "id": identifier,
                "method": method,
                "params": params,
            }
            line = self._exchange(process, canonical_json(envelope), identifier)
            try:
                return self._decode_response(line, identifier)
            except WorkerProtocolError:
                self._abort(process)
                raise

    @staticmethod
    def _decode_response(line: bytes, identifier: int) -> dict[str, Any]:
        try:
            response = parse_reference_json(line)
        except CanonicalizationError as exc:
            raise WorkerProtocolError(f"worker: invalid reference JSON: {exc}") from exc
        if not isinstance(response, Mapping):
            raise WorkerProtocolError("worker: response must be a JSON object")
        if response.get("jsonrpc") != "2.0":
            raise WorkerProtocolError("worker: response is missing the jsonrpc 2.0 marker")
        response_id = response.get("id")
        if type(response_id) is not int or response_id != identifier:
            raise WorkerProtocolError(f"worker: response id does not match request {identifier}")
        if "error" in response:
            if "result" in response:
                raise WorkerProtocolError("worker: response contains both a result and an error")
            error = response["error"]
            if (
                not isinstance(error, Mapping)
                or type(error.get("code")) is not int
                or not isinstance(error.get("message"), str)
            ):
                raise WorkerProtocolError("worker: error envelope must carry an integer code and a string message")
            raise WorkerError(f"worker error {error['code']}: {error['message']}: {error.get('data', '')}")
        result = response.get("result")
        if not isinstance(result, Mapping):
            raise WorkerProtocolError("worker: response result must be an object")
        return dict(result)

    def _exchange(self, process: subprocess.Popen[bytes], frame: bytes, identifier: int) -> bytes:
        stdin, stdout = process.stdin, process.stdout
        assert stdin is not None and stdout is not None
        result: queue.Queue[bytes | Exception] = queue.Queue(maxsize=1)

        def exchange() -> None:
            try:
                stdin.write(frame)
                stdin.write(b"\n")
                stdin.flush()
                result.put(stdout.readline())
            except (OSError, ValueError) as exc:
                result.put(exc)

        deadline = time.monotonic() + self.timeout_s
        thread = threading.Thread(target=exchange, daemon=True)
        try:
            thread.start()
            reply = result.get(timeout=max(0.0, deadline - time.monotonic()))
        except queue.Empty as exc:
            self._abort(process, thread)
            raise WorkerTimeout(f"worker: request {identifier} exceeded its {self.timeout_s}s pipe deadline") from exc
        except BaseException:
            # A caller interrupt can leave the I/O thread mid-request. Do not reuse its pipes.
            self._abort(process, thread)
            raise
        if isinstance(reply, Exception):
            self._abort(process, thread)
            raise WorkerError(f"worker: pipe I/O failed for request {identifier}") from reply
        if not reply:
            self._abort(process, thread)
            raise WorkerError(f"worker: output closed before a reply to request {identifier}")
        return reply

    # -- operations ---------------------------------------------------------

    def ping(self) -> dict[str, Any]:
        return self._request("ping", {})

    def execute(
        self,
        manifest: InputManifest,
        state: Mapping[str, Any],
        mode: str | None = None,
    ) -> ResultReceipt:
        payload = self._request(
            "execute",
            {
                "manifest": manifest.to_dict(),
                "state": snapshot_state(state),
                "mode": mode or self.mode,
            },
        )
        receipt_raw = payload.get("receipt")
        if not isinstance(receipt_raw, Mapping):
            raise WorkerProtocolError("worker: execute result is missing a receipt object")
        try:
            receipt = ResultReceipt.from_dict(receipt_raw)
        except ValidationError as exc:
            raise WorkerProtocolError(f"worker: receipt failed validation: {exc}") from exc
        if receipt.manifest_digest != manifest.digest:
            raise WorkerProtocolError(
                "worker: receipt is bound to manifest "
                f"{receipt.manifest_digest} instead of {manifest.digest}"
            )
        if payload.get("input_digest") not in (None, manifest.digest):
            raise WorkerProtocolError("worker: input digest echo does not match the manifest")
        if receipt.parent_state_root != manifest.parent_state_root:
            raise WorkerProtocolError("worker: receipt parent state root does not match the manifest")
        if payload.get("output_digest") not in (None, receipt.digest):
            raise WorkerProtocolError("worker: output digest echo does not match the receipt")
        return receipt


def worker_from_env(fallback: WorkerClient | None = None) -> WorkerClient:
    """Return the compiled worker when ``RANVIER_WORKER_BIN`` is set."""

    binary = os.environ.get("RANVIER_WORKER_BIN")
    if binary and os.path.exists(binary):
        return SubprocessWorker(binary, mode=os.environ.get("RANVIER_WORKER_MODE", "both_comparison"))
    return fallback or InProcessWorker()
