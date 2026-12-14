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

### Portable v1 parent snapshots

For a new reference manifest, include all four object-valued sections:
`accounts`, `capabilities`, `objects`, and `sequences`. Use `{}` for an empty
section. Set `parent_state_root` to the SHA-256 digest of the canonical JSON
of that complete object, and send the same object as `params.state`. For example:

```python
from ranvier.state import snapshot_state, state_root

state = snapshot_state({"accounts": {"reader": {"balance": 7}}, "sequences": {"reader": 3}})
parent_state_root = state_root(state)
```

Python's `snapshot_state` fills the two omitted sections here. `SubprocessWorker`
completes the state before sending it; it does not change the manifest's root.
The raw Rust stdio worker hashes the canonical JSON of the object *as supplied*.
`ranvier-node execute --backend=reference` requires all four sections; use
`state_to_json(state)` from the same Python module for its `--state` file.

Do not replace a partial object in an existing manifest: the completed object has
a different root. To inspect an archived blob without converting it, use
`ContentAddressedArchive.get_bytes(original_root)`. It checks the stored bytes
against that digest. This guidance is for reference JSON, not native Aptos state.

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
