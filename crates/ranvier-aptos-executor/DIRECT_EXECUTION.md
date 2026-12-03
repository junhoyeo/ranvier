# Qualification: direct AptosVM vs the block executor

This is a **negative native reference test**, not a new production backend. The example executes one actual signed user transaction at index zero with `AptosVM::new` and `execute_single_transaction`, a plain parent resolver plus `try_materialize_into_transaction_output`. Its signature verification and VM are real; it does not use simulation mode. It separately runs the pinned block executor with one and two workers (`BothComparison`) on the identical parent. A difference in any byte of `BCS(Vec<TransactionOutput>)` returns an error. No differences are masked, and neither input file nor a canonical ledger is written.

Use the compatible two-argument funding ABI in #10 and the native fixture exporter from current `main`; this package is kept separate from the RPC/ledger. From the repository root, with the paths to an existing `vault_smoke --export` fixture directory and an existing native ledger binary:

```sh
D=$(mktemp -d)
"$LEDGER" init "$D/ledger.db" "$FIXTURES/anchor.json" "$FIXTURES/parent.bcs"
"$LEDGER" submit "$D/ledger.db" "$FIXTURES/anchor.json" "$FIXTURES/genesis-head.json" a "$FIXTURES/a.bcs" sequential_only 1
"$LEDGER" snapshot "$D/ledger.db" "$FIXTURES/anchor.json" "$D/after-a.bcs"
cargo +1.90.0 run --locked --manifest-path crates/ranvier-aptos-executor/Cargo.toml \
  --example direct_signed -- "$D/after-a.bcs" "$FIXTURES/b-alt.bcs"
```

## Observed boundary on the pinned fixture

Pin `e33e3c1b9e8c4780b488df66fed58ee990de8b16`, parent native version 9, root `cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a`. The direct VM is not a drop-in shortcut for proving the canonical payment. Both paths return `Keep(Success)`, 434 gas and three identical events. All application data bytes and write keys match, yet the persisted storage metadata of `0xa::object::ObjectGroup` differs. Its 655 value bytes have the same SHA3-256 `0f7e3bd6e67cec196fece35880ea53f1eab365e346fef44da7bc9bd9d3305f75`. The direct modification carries a present zero-valued metadata structure; block execution produces the legacy no-metadata form. Thus the additional 17 serialized bytes are consensus-visible:

| Path | Output bytes | Output SHA3-256 | Resulting native state root |
| --- | ---: | --- | --- |
| Direct | 2,915 | `b8fe1d7c2a110365f53f5e3bc9802e0c1ccb75c0a07f17ad8aaad504f8707fb6` | `52126ceae36a0f198486b9f21a2e45618ebb7bfcb08d3f09dc63f570e711567a` |
| Block executor | 2,898 | `9b014a34149755c6c27c4a42ef42242b587f010c88114e61fec08bb5a0add61b` | `9d6fb9d5d2330d239b743da5cd0fa5e11fe8e055c9a931880048e3cdd554be73` |

Additional native controls on the same parent: a correctly signed fixture-owner payment with no grant kept-aborted (201, gas 5, 1,583 bytes); an invalid signature and a valid signature under the wrong stored key discarded (gas 0, 21 bytes each). Those canonical outputs matched the block executor for the controls. Equal aborts/discards do not establish successful-payment equivalence. These were local experiments, not proof generation or public transactions.

The two upstream materialization paths are not equivalent by definition. Compare the [direct VM output conversion](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/aptos-vm-types/src/output.rs) with [block execution's resource-group serialization and delayed-field exchange](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/block-executor/src/executor_utilities.rs). Preserve the distinction between a value write and a group read that needs only delayed-field exchange; also preserve the canonical storage pricing/metadata updates. The observation above is not justification to special-case address `0xa` or strip metadata from receipts. Until the cause is addressed and the outputs **and** roots match, the native adapter's Block-STM path remains the oracle for the guest.
