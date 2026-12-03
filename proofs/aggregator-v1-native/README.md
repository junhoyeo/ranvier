# V1 aggregator native for a witnessed supply cell

This crate registers the original `0x1::aggregator` V1 functions. It does **not** register the factory or V2 natives. `prepare.py` reads Aptos Git objects at `e33e3c1b9e8c4780b488df66fed58ee990de8b16` and refuses to overwrite changed extracted source.

Use `aggregator::make_all(&builder)` with the authenticated native builder. Add `NativeAggregatorContext::new(session_hash, &resolver, delayed_enabled, &UnsupportedDelayedFields)` to the Move session. Derive the real session hash from the checked transaction; preserve the production delayed-field setting. **Any delayed-field resolver call fails.** In particular the infallible ID generator panics instead of returning an invented ID.

`SupplyResolver::new(parent_root, Option<&[u8]>)` accepts one persisted table-row inclusion. The original native reads the handle, key and upper bound from its Move struct and constructs `StateKey::table_item`. The [sibling typed verifier](../pinned-state-row) verifies the inclusion against that key on access. A missing witness or an invalid proof is a storage error, never an absent or zero supply. Creating the resolver does not consume the witness; a transaction can abort without reading this cell.

A subtraction need not access the base. To inspect a successful **bounded diagnostic** session, consume `NativeAggregatorContext::into_change_set`, require the expected V1 `Merge` and empty delayed-field/exchange sets, then call the original `TAggregatorV1View::try_convert_aggregator_v1_delta_into_write_op` on the key and delta the VM emitted. Do not convert a later failure to success. There is no transaction output, epilogue, proof or V2 exchange implementation here.

## Pinned-source boundary

- The complete production `aggregator_v1_extension`, bounded and delta math, `DeltaOp`, `types`, `delayed_change`, `delayed_field_extension`, `error`, `delayed_fields`, V1 helpers and callbacks, and the original **shared** `NativeAggregatorContext`/`into_change_set` are imported unchanged.
- `resolver.rs` retains the original V1/V2 traits and V1 materialization. Only its two blanket host `StateView` adapters and that import are excluded. This port uses the witness-backed resolver and an explicit unsupported delayed-field implementation instead.
- `WriteOp::legacy_modification` constructs the original `BaseStateOp::Modification(StateValue::new_legacy(...))`. The port retains the `PersistedWriteOp` variants in order, `to_persistable` including metadata handling, and `Serialize`. It omits unrelated write-set operations, host helpers and unused derives, not a materialization branch. `StateKey`, `StateValue` and metadata have the same type identities as `ranvier-pinned-state-row`.

```sh
python3 prepare.py "$APTOS_CORE"
cargo +1.97.1 test --locked
# Use the compiler/flags from ../move-core-session/README.md for the SP1 target.
cargo +1.97.1 build --lib --release --locked --target riscv64im-succinct-zkvm-elf
```

## V2 arithmetic differential (host tests only)

`tests/concurrent_supply.rs` opens the complete `0xa / 0x1::object::ObjectGroup` using the #97 pinned `StateKey`, `StateValue`, and sparse-Merkle proof verifier. The local fixture's parent root is `cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a`. The `ConcurrentSupply` member contains `18446744073708746249` and `u128::MAX`. The original Move-to-aggregator conversion yields width 16. No delayed-field ID is instantiated.

The test replays the **observed operands**, not signed transaction execution, using the unmodified `DelayedApplyChange::AggregatorDelta` and `DeltaWithMax`. Independently, `DeltaOp` checks the ordered history: a net subtraction cannot hide an overflowing earlier addition. The full sequential native VM reference runs produced these values:

| Signed fixture | Ordered supply changes | Final value | Full native output SHA3-256 |
|---|---|---:|---|
| b-alt | +17, then −43400 | 18446744073708702866 | `9b014a34149755c6c27c4a42ef42242b587f010c88114e61fec08bb5a0add61b` |
| owner kept abort | −500 only | 18446744073708745749 | `941e8fe6e8b0eaa01c4b30d7a475864d17ad360043d0a4fed0c8d764f79d39a7` |

The instrumented full native runner compared its entire serialized outputs to the uninstrumented baselines (2898 and 1583 bytes respectively). Only the numeric results are compared by the scoped test. This does not run V2 native callbacks in the guest, validate allocator renaming, reproduce a fee charge, implement VM exchange, or establish payment or settlement. Run `python3 prepare.py "$APTOS_CORE"` followed by `cargo +1.97.1 test --locked --test concurrent_supply` here.
