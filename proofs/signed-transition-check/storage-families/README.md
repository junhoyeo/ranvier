# Family identity and complete snapshot roots on RV64

Aptos gives each new layered map and sparse Merkle tree a random `HashValue` to distinguish live families. This is not the tree root, a cryptographic capability, a delayed-field identifier, or a value persisted in `StateKey` or `StateValue`. In the pinned source the field is private: it is initialized in a root, copied into each descendant and tested only for equality. The guest overlay gives each family its own `Arc<()>`, clones it for descendants, and tests `Arc::ptr_eq`. Two live roots with identical contents therefore remain different families. Holding the `Arc` keeps its allocation alive; allocator address reuse after **all** references disappear cannot alias a still-live family. An address is never hashed into a state root or public output. The native implementation remains on its upstream `HashValue::random()` branch.

The overlay also removes only three elapsed-time measurements on zkVM, drops the same owned subtrees inline instead of scheduling host background threads, and uses the pinned updater's existing left/right serial recursion instead of its host-only Rayon pool. It does not skip any updates, proof checks, or layout comparisons. The module import and crate dependencies used solely to configure the proof-reading pool stay present on the host. The full VM may have **other** entropy, worker and clock dependencies. In particular this is not a fix for the randomized sequential delayed-field namespace.

## What the control measures

| Input | Required result |
|---|---|
| Related map/tree, one key | Successful update and normal drop; the 32-byte root matches independent Python SHA3 using the Aptos leaf domain. |
| Layer from an unrelated map | Upstream family assertion halts; zero public bytes. |
| Unrelated tree with the same empty root | Upstream family assertion halts; zero public bytes. |
| Actual chain-83 v9 snapshot from #128 | Canonical BCS round-trip, actual upstream `CryptoHash` on each state key/value **including storage metadata**, and a full sparse-tree update from empty. The guest must produce native root `4f55acbfa2b1dd186832341099cc6fd947d4b884847402dba3b935deac66aac9`. |
| Same snapshot, altered expected root | Fails after recomputing the root; zero public bytes. |

The expected root, supplied to the control, is not self-authenticating. A settlement verifier must independently bind the accepted prior root. SP1's insecure RNG warning is observable in these controls; the `Arc` family mechanism does not request entropy. Diagnostic HashMap seed generation is **not** permission to use predictable randomness for cryptography or allocator equivalence. These are interpreter executions; no proof or withdrawal authority is produced.

## Reproduce

From this directory, use the pinned `e33e3c1` Aptos checkout, the current diagnostic full guest’s **prepared** Cargo manifest (`GRAPH`), Python 3.12+, host Cargo 1.97.1, the pinned `succinct-1.96.0-64bit-v3` compiler and existing [SP1 executor](../../execute-host). This overlay is additive: the other full-graph target partitions and their local paths must already be available. It is not a standalone distribution of the full VM graph. `prepare.py` uses `git archive` for these two crates and their workspace manifest, not mutable working-tree sources. Native source code and lockfiles in the repository are not patched in place.

```sh
python3.12 prepare.py "$APTOS_CHECKOUT" "$GRAPH" "$NEW_STAGE"
# Use the compiler, offline registry, target dir, and RUSTFLAGS documented in ../host-partition.
export AR=riscv64-unknown-elf-ar RANLIB=riscv64-unknown-elf-ranlib
export AR_riscv64im_succinct_zkvm_elf="$AR" RANLIB_riscv64im_succinct_zkvm_elf="$RANLIB"
# Resolve the two staged paths and the control package in the *copied* lock only.
cargo +1.97.1 tree --offline --target riscv64im-succinct-zkvm-elf --depth 0 --manifest-path "$NEW_STAGE/control/Cargo.toml" > /dev/null
cargo +1.97.1 build --locked --release --offline --target riscv64im-succinct-zkvm-elf --manifest-path "$NEW_STAGE/control/Cargo.toml"
python3.12 verify.py "$RUNNER" "$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-storage-families-probe" \
    ../../../fixtures/tao-withdraw-linear/parent.bcs "$NEW_RESULTS_DIR"
```

The production compiler and package builder must never derive trusted program identity from an arbitrary `GRAPH`. The full graph must itself be identified and independently qualified before registering a verification key.
