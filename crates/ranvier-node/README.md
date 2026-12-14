# ranvier-node

The node crate. It builds up to three binaries:

| Binary | Feature | What it is | Guide |
| --- | --- | --- | --- |
| `ranvier-node` | default | Reference protocol roles (`coordinator`, `miner`, `validator`), `execute` and `benchmark`. With `aptos-backend`, `execute` and `benchmark` also accept native signed batches. | Root [`README.md`](../../README.md); [`NATIVE_EXECUTION.md`](NATIVE_EXECUTION.md) |
| `ranvier-native-ledger` | `aptos-backend` | Admin tool for the durable SQLite ledger: `init`, `head`, `snapshot`, `submit`. | [`NATIVE_LEDGER.md`](NATIVE_LEDGER.md) |
| `ranvier-native-http` | `aptos-backend` | Three local loopback roles for native signed execution: `keygen`, `serve`, `submit`. | [`NATIVE_HTTP.md`](NATIVE_HTTP.md) |

**Everything here is local.** The reference roles and the native service
choose their head from a configured local coordinator; there is no public
consensus and no L1 validity proof. `subtensor.rs` encodes unsigned calls and
has a read-only client; it does not submit transactions. See the root README's
implementation status table.

## Two backends

A default build runs the reference executor from
[`ranvier-core`](../ranvier-core/README.md) only. The `aptos-backend` feature
adds in-process execution of signed Aptos batches through
[`ranvier-aptos-executor`](../ranvier-aptos-executor/README.md), plus the
SQLite ledger and the native HTTP service. A build without the feature rejects
a native request; it does not substitute reference results. The network roles
of `ranvier-node` speak the reference protocol in both builds.

The existing Rust miner and coordinator `GET /health` responses report the
serving crate's package `version` and the configured executor's `backend` name
and `backend_version`. The [reference worker](../ranvier-worker/README.md)
reports the same distinction on `ping`. Health metadata is unauthenticated and
self-reported: a backend version is a VM label, not a binary digest, signed
build attestation or L1 confirmation. They do not change the
native HTTP service, signed receipts or their encodings.

## Build and test

Default build, from the repository root, as in the root README:

```sh
cargo test --workspace
cargo build --release
```

Native build (Rust 1.97.1):

```sh
cargo +1.97.1 build --locked -p ranvier-node --features aptos-backend --bins
```

`ranvier-node --help` prints the usage text, which lists every command and
flag. The three guides give complete walkthroughs with
the fixtures they need.

## Source layout

The root README lists what each reference-protocol source file holds.
`native_ledger.rs` and `native_http/` are compiled only with `aptos-backend`.
