# Original V1 supply decrement inside the signed payment body

On the real `b-alt` path, the guest registers the [pinned V1 aggregator natives and context](../aggregator-v1-native/README.md) and installs `NativeAggregatorContext` for the signed transaction's real user-session hash. There is **no synthetic subtraction or write**. The native takes the aggregator ID and limit from the actual Move value in `CoinInfo`, charges its native gas, and calls `Aggregator::sub`. The original context converts that in-session delta into `AggregatorChangeV1::Merge`. For this diagnostic, the code opens the native-emitted key in the independently supplied parent using the [pinned `StateKey` / `StateValue` inclusion verifier](../pinned-state-row/README.md), then calls `TAggregatorV1View::try_convert_aggregator_v1_delta_into_write_op` on the original delta. An absent or invalid V1 opening never stands for zero supply. An unrelated user-body abort need not access the V1 cell at all.

This integrated test does not qualify V2 or write back a partially executed payment. The resolver refuses to hand persisted concrete member bytes to the VM as delayed IDs. When given a delayed group-member layout it authenticates that member and identifies its concrete SHA3 before rejecting the missing exchange. Any pending V1 write is printed as a **discarded intermediate observation**, not included in an accepted `TransactionOutput`. The unsupported V2 resolver cannot allocate an ID or return a default value. Even if a subsequent path returned normally with unprocessed aggregator changes, this version would refuse to call that a completed payment.

## Fixture

* Funded transaction: V1 produces `Negative(17)`, bounded history `[-17,0]`, upper bound `u128::MAX`. The native-emitted key is the APT V1 table row from [the authenticated CoinInfo](../move-core-session/PAYMENT-SUPPLY.md). The original converter maps 100,000,166 to 100,000,149; WriteOp BCS `011095e1f505000000000000000000000000` equals [the full native oracle](../../crates/ranvier-aptos-executor/examples/native_aggregator_v1.rs). This row has no value metadata, before or after. There is no general metadata normalization.
* In the same signed execution, the next unsupported read is `0x1::fungible_asset::increase_supply`, offset 11, `Exists<ConcurrentSupply>` in the metadata object's `ObjectGroup` at `0xa`. The persisted 32-byte member is SHA3-256 `c4e27664111e36f45e7df0179fa0c6786b064d197b15de9ddd10752a1203bd1f`. The pinned VM requests a layout that marks the aggregator's first `u128` as a delayed field. The guest does **not** cast the concrete value to an ID, disable the feature, register a dummy V2 callback, or accept a caller-chosen seed. It exits 1 with zero public bytes. The later `+17` mint, `−43,400` fee change and the final post-root are [native observations](../../docs/evidence/native-delayed-field-exchange/README.md), not guest results. Equality under two observed prefixes is not a proof for all allocator namespaces.
* The separately signed owner takes the original vault abort 201 before touching the supply. With no V1 witness its 215-byte body report is unchanged. This still does not produce the canonical kept-abort cleanup output or post-root.

## Reproduce

Prepare the unchanged upstream sources and build `payment-body` with the [pinned RV64 toolchain and flags](../move-core-session/README.md#reproduce). Follow [the input preparation](COIN-CONVERSION.md#reproduce) for `$ROOT`, `$D/agent.bcs`, and `$D/agent-reads.bcs`. Use the root-matched full Aptos persisted-row opening, not just the decoded table value:

```sh
python3 prepare.py "$APTOS_CORE"
V1=../pinned-state-row/fixture/before.witness
cargo +1.97.1 run --locked --bin payment-body -- "$ROOT" "$D/agent.bcs" "$D/agent-reads.bcs" "$V1" "$D/new-native.bcs"
# Expected: a logged V1 intermediate write, followed by an unsupported delayed-layout error; no public file.
cargo +1.97.1 build --locked --release --bin payment-body --target riscv64im-succinct-zkvm-elf
ELF="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/payment-body"
"$HOST" "$ELF" "$D/new-guest.bcs" "$ROOT" "$D/agent.bcs" "$D/agent-reads.bcs" "$V1"
```

As controls, substitute `../pinned-state-row/fixture/after.witness` (valid at a different root), or give an empty record (missing proof). Neither can materialize the V1 write against this parent. The [standalone native qualification](../aggregator-v1-native/qualification/README.md) can report the V1 delta in isolation; the full funded body cannot report a transaction outcome until delayed exchange, epilogue, final materialization, full output BCS and post-root are qualified together.
