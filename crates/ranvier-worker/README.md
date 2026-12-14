# ranvier-worker

A single binary that exposes the **reference executor** from
[`ranvier-core`](../ranvier-core/README.md) over JSON-RPC on stdio. It is the
isolated execution process that the Python package talks to.

It does not run the Aptos Move VM. Native signed execution is in
[`ranvier-node`](../ranvier-node/README.md) built with `aptos-backend`.

## Protocol

Newline-delimited JSON-RPC 2.0: one request per line on stdin, exactly one
response per request on stdout, diagnostics on stderr. The worker exits 0 on
`shutdown` or end of input.

| Method | Result |
| --- | --- |
| `ping` | Status, worker name, `ranvier-core` package `version` (the shared workspace version), `protocol` (currently 1), and the executor’s `backend` name and `backend_version`. |
| `execute` | Executes one manifest with the reference executor. |
| `shutdown` | Stops the loop. No response is written. |

The request and response shapes are defined in
`crates/ranvier-core/src/rpc.rs`.

## Build and use

From the repository root (`Makefile` target `worker`):

```sh
cargo build --release --bin ranvier-worker
```

The Python client `ranvier.worker.SubprocessWorker` drives this binary.
`worker_from_env` uses it when the environment variable `RANVIER_WORKER_BIN`
names an existing file, with `RANVIER_WORKER_MODE` selecting the execution mode
(default `both_comparison`). `python/tests/test_worker.py` builds the binary
with Cargo and compares its receipts with the Python executor.
