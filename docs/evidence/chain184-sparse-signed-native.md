# Chain184 sparse signed-block native experiment

**In short.** This note asks whether the chain-184 payment window can be executed against only the state rows it touches, each proven against the parent root, instead of the full snapshot. Natively it can: the VM read 78 distinct keys (73 present, 5 absent), the openings were 259,848 bytes against a 590,752-byte full parent, and the outputs and every intermediate root matched full-state execution. This is a native experiment with the original RNG. No guest ran and nothing was proven. *Last checked against commit `63def1e` (2026-12-06).*

This local no-network experiment executes the exact chain184 v7 two-transaction signed block in the pinned native VM, with the **original native RNG unchanged**. The strict namespace-erased guest overlay is a separate qualification; it was not used here. This is not an accepted head, a proof, a complete #123 public statement, or funded L1 authority.

The first run uses a recording StateView over the complete independently pinned parent. It captures all state keys read by the VM, including code and configuration, and unions all materialized write keys. It exports each opening against the same full v7 root using the typed Aptos extended-proof exporter from the local sparse deposit experiment. The sparse run executes the **same two-input block once**, preserving its original block context and transaction indices 0 and 1; it checks complete TransactionOutput equality with both the full execution and the independent recorded output BCS. It then applies ordered outputs on the single authenticated parent scratchpad, retaining the preceding in-memory state between updates. A write to a previously changed key is validated against the previous output's value, not a stale original row. Every written key still requires an authenticated original opening. The result roots and state after each output are compared with independent full snapshot recomputation, and the final full snapshot with the independently retained poststate. Before each output, the storage-principal observer is checked using values and metadata authenticated from the sparse parent, accounting for preceding outputs.

The canonical strict feature-36-disabled chain184 fixture has parent v7 root `9b6b22ed7cb0a9b4e423a27b9638139062747834ce159d64df923ffbbaf85917` and retained two-input signed vector SHA3 `6991b647291b5f9ea6718eb83dc2c71ba6ab9a761d4cb544afead8cfa82fb872`. The vector digest is not the #123 ordered envelope. Native replay recorded **78 distinct VM/config reads**, all opened: 73 inclusion and 5 non-inclusion, with 8 distinct materialized write keys. The complete BCS openings were **259,848 bytes**, SHA-256 `510bf7152ae30aa749c8ca3575e1d7795c3860043e9e6e34f6cc233780468ab0`. The full parent was 590,752 bytes. This is a byte count, not proof cost, memory usage, or a guest-cycle estimate.

| Outcome | Root | Gas | Storage fee | Refund | Principal added (slot / bytes) |
| --- | --- | ---: | ---: | ---: | --- |
| Success | `acdc3347901355cd8eea5381aa0e1ea55e5b4593e5698340b3d945337b0e42fb` | 1461 | 144320 | 0 | 120000 / 24320 |
| Kept `E_BUDGET_EXCEEDED` abort 204 | `a36f4934f8ab5cd6b7b6a95949bfef05fe5d65e0fa5be331d1b63f1730d5dab1` | 7 | 0 | 0 | 0 / 0 |

These are per-window physical observations. The 146,800 rao fee-holder inflow includes 144,320 rao refundable principal; it is not 146,800 earned plus 144,320 principal. No prior cumulative counters or L1 head are inferred. See [chain184-alpha-native-projection.md](chain184-alpha-native-projection.md) for its full additional application-state and fee-account observations.

The host exporter rejects wrong parent roots, altered values, missing opened rows, and unused extra openings. Differential tests cover intermediate roots, repeated writes, mixed deletion/insertion and non-inclusion, plus leaf-vs-internal sibling relabeling. Proofs are checked against the pinned original parent; no sibling forks are combined. See [chain83-sparse-deposit.md](chain83-sparse-deposit.md) for critical sibling type and state-view limitations: the root does not authenticate last-change version, usage or hot-state data, and the view mirrors only the restricted full-snapshot model.

## Reproduce

Use the retained independent `delayed-field-payment-artifacts/{parent,transactions,outputs,poststate}.bcs` (machine-local, unpublished evidence; not in this repository; [the projection note](chain184-alpha-native-projection.md#reproduce) lists the three of these files that are tracked under `fixtures/`) and a new output path. From `crates/ranvier-aptos-executor` with the pinned native dependencies cached:

```sh
cargo +1.90.0 test --locked --offline --test sparse_differential
cargo +1.90.0 run --locked --offline --example chain184_sparse_signed -- \
  "$PARENT" "$SIGNED_VECTOR" "$EXPECTED_OUTPUTS" "$EXPECTED_POSTSTATE" "$NEW_WITNESS"
```

The later namespace-erased guest overlay must be independently staged, built, executed, and qualified; this native run neither patches the runtime nor claims that such a guest ran. No proof or paid prover was used.
