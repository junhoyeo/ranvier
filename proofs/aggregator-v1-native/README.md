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
