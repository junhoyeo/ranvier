# Aptos execution adapter

This package runs signed Aptos transactions against an Aptos `StateView` using
`AptosExecutor::new(ExecutionSettings { .. })`. Its backend identity is
`AptosExecutor::BACKEND` (`Aptos`). It does not select the worker backend or
connect the node to a database, RPC transport, or chain.

## Build and test

From the repository root:

```sh
cd crates/ranvier-aptos-executor
cargo +1.90.0 check --locked
cargo +1.90.0 test --locked
```

Use a host with at least two logical CPUs for the parallel test. The local
Cargo config supplies `--cfg tokio_unstable`, required by `aptos-runtimes` at
the pin. When invoking Cargo from the repository root use
`--config crates/ranvier-aptos-executor/.cargo/config.toml` as well as
`--manifest-path crates/ranvier-aptos-executor/Cargo.toml`. Cargo does not load
a nested config from the manifest path. Cargo also does not inherit dependency
workspace patches: this standalone manifest pins upstream's Merlin fork for
`aptos-dkg`. The node workspace carries the same patch and build cfg. Its
native execution and benchmark commands are documented in
[`ranvier-node/NATIVE_EXECUTION.md`](../ranvier-node/NATIVE_EXECUTION.md).

## Input and output

`execute` accepts `Vec<SignedTransaction>`, verifies the authenticators with
the pinned Aptos implementation, and returns the complete `TransactionOutput`
vector. Feed canonical Aptos transactions (BCS), not reference-executor JSON.
A failed signature produces an invalid transaction in the VM, not an authorized
transfer. Pass the same immutable parent state throughout the call.

`SequentialOnly` sets executor concurrency to one. `ParallelOnly` uses the
configured pool and requires at least two workers. `BothComparison` runs both
on the same input and compares the raw outputs before returning. No path uses
the reference executor. The upstream parallel executor treats a fatal block
failure as a panic when sequential fallback is disabled.

To materialize results, call `apply_outputs` on a **complete** in-memory parent
snapshot and then `state_commitment` on that snapshot. The latter builds the
Aptos sparse Merkle tree over native key and value hashes, including storage
metadata. It is not a receipt hash, transaction accumulator, or a witness
verifier. Kept Move aborts discard application writes; the gas, fee events,
and sequence-number effects of executing the transaction still apply.

## Vault replay

The default integration test constructs three small signed Move scripts on test
genesis, including a kept abort. It does not contain a copy of the payment
vault. To verify the actual vault and `agent_pay` artifacts, use the corrected
Move package and the compatible Aptos CLI (7.11.1):

```sh
# From this crate directory. MOVE_DIR may point to a separate Move worktree.
MOVE_DIR=../../move
aptos move compile --package-dir "$MOVE_DIR" --save-metadata
cargo +1.90.0 run --locked --example vault_smoke -- "$MOVE_DIR/build/Ranvier"
```

The example publishes the package on an in-memory test genesis. Each owner
calls `fund_vault<AptosCoin>(&signer, vault_addr, amount)` with its own vault
address and a funding amount. The owners then issue grants to distinct agents. It executes payments from both
vaults and a conflicting nonce replay. It checks statuses and recipient
balances, compares complete transaction outputs, applies both vectors to
isolated copies of the parent, and compares sparse Merkle roots. It prints the
write sets, including protocol-level effects. The accounts, balances and gas
settings are test fixtures only. The example never broadcasts a transaction.
