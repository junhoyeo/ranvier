# ranvier-subnet (Python reference package)

Python reference implementation of the Ranvier JSON reference protocol:
canonical encoding and models, the reference state machine, the coordinator,
miner and validator roles, a content-addressed archive, and clients for the
execution worker.

[`ranvier.subnet`](ranvier/subnet/README.md) is the subnet in which miners sell
SP1 proofs of real Move batches. It has its own guide. Everything below is about
the older parts of the package.

They are a **reference model**, not the native path. They do not run the
Aptos Move VM, do not use the SQLite ledger, and produce no proof. The
native service is documented under
[`crates/ranvier-node`](../crates/ranvier-node/README.md). The root
[`README.md`](../README.md) describes the protocol this package models.

## Modules

| Module | Role |
| --- | --- |
| `ranvier.models` | Immutable protocol models and the canonical JSON profile used for SHA-256 commitments. |
| `ranvier.state` | Deterministic reference state machine and executor. |
| `ranvier.archive` | Content-addressed store for manifests, snapshots and receipts. |
| `ranvier.coordinator` | Ordering, immutable manifests, idempotent submission, canonical head. |
| `ranvier.miner` | Executes a batch through a worker and attests the receipt with a hotkey. |
| `ranvier.validator` | Replays a batch, compares every semantic field, scores latency, archives checkpoints. |
| `ranvier.worker` | Worker clients. `InProcessWorker` runs the Python executor; `SubprocessWorker` talks newline-delimited JSON-RPC to the Rust `ranvier-worker` binary. `worker_from_env` selects the binary when `RANVIER_WORKER_BIN` points at one. |
| `ranvier.hotkey`, `ranvier.request_auth` | Signing and verification for receipts and for `POST /v1/execute`; see [`EXECUTE-AUTH.md`](EXECUTE-AUTH.md). |
| `ranvier.benchmark` | Benchmark harness comparing the layered roles with a serial baseline. |
| `ranvier.testnet`, `ranvier.testnet_weights` | Manual Bittensor Testnet acceptance procedure for a checkpoint and weights. |

## Reading reference JSON

`ranvier.models.parse_reference_json` accepts one UTF-8 JSON value. Object
names must be unique after unescaping. Numbers must be integers in the signed
safe range (`-(2^53-1)` through `2^53-1`), and strings must contain valid
Unicode scalars. Whitespace, key order and valid escape spellings may vary;
`canonical_json` still determines the bytes used for a commitment.

A reference checkpoint has an array of entries. Its digest fields are
64 lowercase hexadecimal characters and its hotkeys are nonempty UTF-8
labels. Version is a positive safe integer; the other integer fields are
nonnegative safe integers. These structural checks do not establish that
scores are eligible, a signer controls an account, or a chain accepted the
compact commitment. The operator tool applies its own narrower checks.

The Python snapshot text reader, typed archive reads, reference-worker replies
and [signed reference HTTP bodies](EXECUTE-AUTH.md#reference-http-body) use
this profile. The HTTP server verifies the received bytes before it parses
them. A worker reply must have the integer ID the client
sent and exactly one of `result` and `error`. The Rust worker ignores lines
containing only JSON whitespace and parses other lines as received. Raw
archive blobs are still read and hashed exactly as stored. This does not
change authenticated byte preimages, native execution, or stdio frame or nesting limits.
For a new manifest, use the [four-section reference snapshot](../crates/ranvier-worker/README.md#portable-v1-parent-snapshots)
so the Python executor, Rust worker and offline reference CLI commit to the same parent.

`SubprocessWorker.timeout_s` covers the request write, flush and wait for a
reply under one deadline. Timeout or broken I/O retires the direct child. The
client never retries the failed request itself: it might already have reached
the worker. A later, independent request starts a fresh process. A well-formed
remote error does not retire a healthy worker. Diagnostics go to the caller's
stderr rather than an unread pipe. An idle worker shuts down on stdin EOF.

The timeout is not a bound on lock acquisition, process creation, JSON work
or OS cleanup time. Run the worker itself, not a launcher whose descendants
keep the pipe handles open. This client is not a process-tree supervisor.

## Install and test

Python 3.10 or newer. From the repository root, as in the root README:

```sh
cd python
python3 -m pip install -e ".[dev]"
python3 -m pytest
```

`make test-python` runs the same test command. The only required runtime
dependency is `cryptography`; the `bittensor` extra adds the Bittensor SDK.
`tests/test_worker.py` builds `ranvier-worker` with Cargo and compares the Rust
binary's receipts with the Python executor over the real subprocess protocol,
so the full suite needs a Rust toolchain.

Shared fixtures are in [`fixtures/`](../fixtures/README.md)
(`parity_batch.json`, `manifest_wire_cases.json`,
`testnet-spec497-unsigned-vectors.json`).

## Commands

Benchmark, from the `Makefile` target `benchmark`:

```sh
cd python && python3 -m ranvier.benchmark --rounds 3 --size 16 --output benchmark
```

The parser also accepts `--tau-ms` and `--deadline-ms`. The same entry point is
installed as the `ranvier-benchmark` console script.

`python -m ranvier.testnet` has the subcommands `status`, `preview`, `submit`,
`verify-checkpoint` and `verify-weights`. It can sign and submit to Bittensor
Testnet with a wallet. Do not run it from this summary: follow
[`docs/testnet-operator.md`](../docs/testnet-operator.md), which pins the SDK
versions and gives the full procedure and its limits.
