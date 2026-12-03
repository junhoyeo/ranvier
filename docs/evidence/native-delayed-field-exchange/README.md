# Native delayed-field exchange: two sequential b-alt executions

These are **native traces**, not SP1 execution or a proof. A private source copy of `aptos-block-executor` at the Ranvier adapter’s pinned revision `e33e3c1b9e8c4780b488df66fed58ee990de8b16` received only the [stderr logging patch](trace.patch). No cargo cache source was modified. Each run started a fresh OS process and executed the full signed batch via `ranvier_aptos_executor::wire::execute_native(parent, batch, Mode::SequentialOnly, 1)`. The original ID allocator and its randomness remained active. Neither its seed nor a chosen delayed ID was a replay input.

| Same inputs and independently checked outputs | SHA3-256 or root |
| --- | --- |
| After-A native state root | `cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a` |
| `b-alt.bcs` complete batch SHA3-256 | `1446372db0ecb4fe299ed4f3a902faf4f904cafb8720aafe1609040b23f2aba5` |
| All 2,898 native `TransactionOutput` BCS bytes | `9b014a34149755c6c27c4a42ef42242b587f010c88114e61fec08bb5a0add61b` |
| Recomputed post-state root | `9d6fb9d5d2330d239b743da5cd0fa5e11fe8e055c9a931880048e3cdd554be73` |

Both emitted the same complete BCS bytes as the earlier **uninstrumented** native oracle (byte comparison, not just statuses). Both recomputed the same final root from native execution. No `TransactionOutput` or metadata was reconstructed to force a match.

| Observed fact | [Run 1](run-1.txt) | [Run 2](run-2.txt) |
| --- | --- | --- |
| Random sequential start index and allocated index | 372000000 | 561000000 |
| Width | 16 | 16 |
| First 16 bytes of `ConcurrentSupply` immediately **before** exchanging ID back to value | `1000000000452c160000000000000000` | `10000000402e70210000000000000000` |
| First 16 bytes **after** exchange, before group serialization | `920cf3ffffffffff0000000000000000` | `920cf3ffffffffff0000000000000000` |

**Where the data changed.** `TemporaryValueToIdentifierMapping::value_to_identifier` lifted the persisted aggregator value `18446744073708746249`. The sequential bounded-delta path saw `+17` against that base, then `−43400` against `18446744073708746266`. The second operation includes the transaction fee, not just the body mint. Before group serialization, `identifier_to_value` resolved the ID to `18446744073708702866`. `map_id_to_values_in_group_writes` patched only the first `u128` of `0xa/0x1::object::ObjectGroup/0x1::fungible_asset::ConcurrentSupply`; the next 16 bytes (maximum) remained all `ff`.

**Where metadata was selected.** `LatestView::get_group_reads_needing_exchange_sequential` finds grouped reads whose delayed IDs were changed and gets the actual `StateValueMetadata` and group size. In [`groups_to_finalize!`](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/block-executor/src/executor_utilities.rs), this exchange-only path constructs the metadata write with `StateValue::new_with_metadata(Bytes::new(), metadata)`. `map_finalized_group` recorded the `0xa` group on this path (`read_needs_exchange=true`, 655 bytes, **inner None**, i.e. legacy metadata). The sender and recipient store groups were direct writes, both 300 bytes. The sender's metadata was also inner None; the recipient's was **inner Some** with zero slot deposit, byte deposit and creation time. `serialize_groups` sets the BCS map bytes on the selected metadata operation. An outer `Some(StateValueMetadata { inner: None })` in the trace means a present value with legacy metadata, not a deleted value and not `Some(all zero)` metadata.

**Repeat the observation.** Export `after-a.bcs` and `b-alt.bcs` as described in [the native fixture procedure](../sp1-guest-dependency.md). On a clean private checkout of the exact Aptos revision, run `git apply --check --unidiff-zero /absolute/path/to/trace.patch` and then `git apply --unidiff-zero /absolute/path/to/trace.patch`. Use the traced block executor as the source for the adapter's `aptos-block-executor` dependency **including transitive uses through `aptos-vm`** (verify with `cargo tree`). The measured build used a Cargo source patch pointing at a private copy of that crate; its package metadata and dependency versions were taken from the pinned Aptos workspace, with same-revision Aptos dependencies remaining git-pinned. Call the sequential adapter in two fresh processes. Save stderr and each `NativeOutput.outputs_bcs` to separate files and `cmp` them with the unmodified oracle; also check `NativeOutput.final_root`. New start indices are expected, but not guaranteed, to differ. The indices shown here are observations, not expected inputs.

This one-fixture comparison distinguishes temporary identifier bytes from committed state. It does **not** establish that arbitrary ID allocation, alternate materializers, a fixed seed, a host-provided ID, or a different VM schedule is equivalent. See [the guest read boundary](../../../proofs/move-core-session/PAYMENT-SUPPLY.md) for what the guest still refuses.

## Run the recorded-vector differential

From `crates/ranvier-aptos-executor`, run `cargo +1.90.0 test --locked --test recorded_exchange`. It needs no node, network or VM run once the pinned dependencies are cached. The committed `after-a.bcs` is the **complete** offline parent snapshot, not a trace-provided supply leaf. `run-1-output.bcs` and `run-2-output.bcs` are the separate original exports; `oracle-output.bcs` is the uninstrumented reference. Equal files are intentional.

For each recording independently, the integration test verifies the parent commitment and signature, derives the transfer amount and fee from the signed script and canonical output, opens `ConcurrentSupply` and all three groups' metadata in the parent, and checks every trace line. It uses the pinned Move serializer with the fixture's nested aggregator layout, Aptos delayed-value conversions and bounded signed arithmetic. It checks the entire reserialized `0xa` map against the applied write and recomputes the root over the full resulting snapshot. The remainder of the transaction output, including gas used, is **observed**, not generated by this check. Tamper controls change an ID, width, fee sign, member bytes, metadata, output bytes and remove a trace event.

The only use of either recorded prefix is as a label in this test-only binding. The test does not run `LatestView`, construct a transaction state view, regenerate the native trace, prove the layout of other resources or establish a guest allocation policy. No production code takes these labels or outputs as inputs.
