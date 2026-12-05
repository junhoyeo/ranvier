# Aptos execution adapter

This package runs signed Aptos transactions against an Aptos `StateView` using
`AptosExecutor::new(ExecutionSettings { .. })`. Its backend identity is
`AptosExecutor::BACKEND` (`Aptos`). It does not select the worker backend or
connect the node to a database, RPC transport, or chain.

## Build and test

The publish-candidate draft shares the prepared Aptos VM overlay with the
chain-184 guest. Before running Cargo, prepare `.chain184-guest` using the
pinned Aptos checkout and crate archives as documented in
`proofs/chain184-settlement-draft/prepare_overlays.py`. The prepared directory
is build output, not an authenticated production deployment.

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

## Native prologue-only oracle

`native_prologue` accepts a complete native parent, its expected root, and canonical signed bytes for a legacy Ed25519 sequence-number script. It invokes `AptosVM::validate_transaction` on the full native state. That API runs the signature, gas and Move prologue checks, but drops the session and tolerates `SEQUENCE_NUMBER_TOO_NEW` for mempool admission. An accepted validator result alone does **not** establish that the prologue succeeded or had no effects.

The example therefore verifies the signature and opens a second native `AptosVM` session with the same transaction metadata and state. It checks that the snapshot features select `0x1::transaction_validation::unified_prologue_v2`, constructs the pinned non-fee-payer arguments and runs the Move function with the same system `UnmeteredGasMeter`. It finishes the session with the environment's change-set configuration and requires an empty `VMChangeSet`, empty returns and empty mutable outputs. The JSON report describes that session only. No payload, epilogue, fee charge, SP1 proof or live chain is involved.

```sh
ROOT=cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a
cargo +1.90.0 run --locked --example native_prologue -- \
  "$D/after-a.bcs" "$ROOT" "$D/b-alt.signed.bcs"
```

On the after-A version 9 fixture, signed SHA3-256 `8d89dac6d754a6d2b831f16203dca1a729ecfdf746bddcbab27c308535de9151` passed. At gas feature version 43, the prologue returned no values and produced no resource writes, aggregator writes or deltas, delayed field changes, or events. This is a native oracle, independent of the guest's restricted resource resolver and native table.


### Native V1 supply delta oracle

`native_aggregator_v1` executes only the fixture payment script after the reference prologue. It uses the pinned argument combiner, production gas meter, and `SessionId::txn_meta` on the native parent. It finishes the payload session **before** fee settlement, requires exactly one V1 delta and no V1 writes, and checks the key against `CoinInfo<AptosCoin>::supply`. It calls `VMChangeSet::try_materialize_aggregator_v1_delta_set` and compares the resulting `WriteOp` with the corresponding entry in a separately exported successful native output. This checks the V1 supply entry, not every output field. No chain submission or proof is involved.

```sh
python3 ../../proofs/transaction-prologue/prepare.py "$APTOS_CORE"
cargo +1.90.0 run --locked --features prepared-entry-reference --example native_aggregator_v1 -- \
  "$D/after-a.bcs" "$ROOT" "$D/b-alt.signed.bcs" < "$D/one-output.bcs"
```

`one-output.bcs` is BCS `Vec<TransactionOutput>` for the signed fixture. At the version-9 parent, the native produced `Negative(17)`, max `u128::MAX`, with achieved range `[-17, 0]`. Both old and new state values had no metadata. Materialization changed the value from 100000166 to 100000149 and matched the canonical write bytes `011095e1f505000000000000000000000000`.

The unresolved guest boundary is not an unknown supply cell. The original context needs V1 `StateKey`/`StateValue` resolver types and delayed-field types even if no V2 native is registered. At this Aptos pin the isolated `aptos-aggregator` + `sp1-zkvm = 6.10.0` dependency check fails on RV64 at `getrandom` 0.1.16. The [no-guest-OS-entropy diagnostic](https://github.com/junhoyeo/ranvier/blob/0abe1b94ceef205d3ed7327a7027409f7ba9d51a/proofs/signed-transition-check/README.md), applied only in a scratch copy, removes that normal target edge; the next error is `mio` 1.2.5 (unresolved `crate::sys::IoSourceState`). One target dependency path is `aptos-aggregator → aptos-types → aptos-dkg → aptos-runtimes → tokio → mio`. This is not an RV64 aggregator implementation.
