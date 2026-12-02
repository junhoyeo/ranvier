# Native Aptos execution in the node

The node has two offline execution commands. `execute --backend reference`
reads a reference JSON manifest and state. `execute --backend aptos` and
`benchmark --backend aptos` read canonical BCS inputs and run the pinned Aptos
VM inside the node process. Neither command reads the network, signs new
transactions, or writes a canonical head. The existing `ranvier-node` HTTP roles (`miner`, `validator`, `coordinator`)
and the legacy worker still speak the reference protocol. Native signed HTTP uses
[the separate local `ranvier-native-http` service](NATIVE_HTTP.md). They
do not support this native input format. The node rejects an explicit Aptos
selection for those roles rather than running Reference.

## Reproduce the vault batch

Use Rust 1.90.0, a native compiler and Aptos CLI 7.11.1. From the repository
root, set `MOVE_DIR` to the Move package from the compatible Move revision
(`c7e2fe2` in PR #10). The example uses its three-argument funding entry
(`signer`, `vault address`, `amount`). Do not use older Move build artifacts.

```sh
aptos move compile --package-dir "$MOVE_DIR" --save-metadata
# Use a new directory. The exporter refuses to replace an existing one.
FIXTURES=$(mktemp -d)/vault
cargo +1.90.0 run --locked --manifest-path crates/ranvier-aptos-executor/Cargo.toml \
  --example vault_smoke -- "$MOVE_DIR/build/Ranvier" --export "$FIXTURES"
cargo +1.90.0 build --release --locked -p ranvier-node --features aptos-backend
./target/release/ranvier-node execute --backend aptos --mode both_comparison \
  --state "$FIXTURES/parent.bcs" --input "$FIXTURES/mixed.bcs" --workers 2
./target/release/ranvier-node benchmark --backend aptos --rounds 5 --warmup 1 \
  --state "$FIXTURES/parent.bcs" --input "$FIXTURES/independent.bcs" --workers 2
```

`mixed.bcs` contains two successful payments followed by a kept nonce-replay
abort with code 205. `independent.bcs` contains just the first two payments,
which target distinct vaults but still share Aptos framework write keys. These
small fixtures test correctness; they are not capacity estimates.

## Inputs, checks and outputs

The v1 binary encoding is defined in `ranvier_aptos_executor::wire`. Producers
can call `encode_parent` and `encode_batch`; neither encoder signs a request.

- The parent contains the `RVAPAR01` tag, a local version and every live native
  key/value pair, including storage metadata. It is a fully materialized cold
  snapshot, not a proof or a persistent Aptos DB. Its clock and chain ID come
  from on-chain resources in the supplied snapshot, not the host clock.
- The batch contains `RVABAT01`, the exact Aptos revision, chain ID, parent
  version, expected Aptos sparse Merkle root, and ordered canonical bytes of
  signed Aptos user transactions. Wrong tags, mismatched pin, parent, or chain,
  malformed signed bytes, and mainnet chain ID are errors. Transaction signature
  verification and the normal Aptos prologue determine VM acceptance; a valid
  encoding with an invalid signature is discarded by the VM.
- The consistency checks do **not** authenticate a canonical chain checkpoint.
  A state root commits key/value data, not the supplied version. Two files
  supplied by one party do not prove their own provenance. For live integration,
  the caller must bind the version, root, framework, chain domain and build to
  a trusted parent. The fixture's local version starts at zero after seeding
  test genesis; the seven applied signed setup transactions advance it to seven.
- The node returns the backend identity, pin, parent version/root, batch and
  output digests, ordered statuses, and post-state sparse Merkle root. `execute`
  includes `outputs_bcs`, the hex encoding of Aptos `Vec<TransactionOutput>`
  (writes including metadata, events, gas and status). The upstream BCS format
  omits auxiliary diagnostics. Digests of the batch file and serialized output
  vector are SHA3-256; state roots are native Aptos sparse Merkle roots. They
  are not reference JSON receipt hashes or L1 confirmations.

## What the benchmark measures

See the [matched vault benchmark and measured results](../../docs/benchmarks/aptos-node.md) for equal-size distinct- and shared-vault workloads.

The benchmark prepares the parent, signed input and Rayon pool once per process.
Each round runs a sequential pass (concurrency one) and a Block-STM pass on the
same parent, alternating which goes first. Warmup pairs are excluded. All
passes must produce identical full native outputs; a mismatch fails the command.
The final commitment is calculated from the checked outputs and the unchanged
parent. `execution_us` includes signature verification, per-block VM/cache setup
and execution, but excludes reading files, decoding the batch, allocating the
pool, and applying/hashing the returned writes. `preparation_us` covers typed
input validation and pool construction. Command wall time also includes file I/O
and reporting. This is local independent re-execution, **not** a network
validator measurement, signed miner/validator round trip or speedup guarantee.
