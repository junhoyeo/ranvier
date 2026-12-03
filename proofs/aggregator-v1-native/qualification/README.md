# Check V1 subtraction independently of V2

This diagnostic calls the original `0x1::optional_aggregator::sub` Move function in the pinned VM, with the original V1 native registered and the production meter. It does **not** execute the entire vault payment or authorize a withdrawal. The mutable function argument is the complete `OptionalAggregator` field extracted from an inclusion for `CoinInfo<AptosCoin>`; the amount comes from the signed, prechecked fixture script. The session hash uses the real `Txn` identity. Code and factory configuration are authenticated at the same externally supplied root. There is no V2 callback, made-up ID, event, fee or post-state claim.

The program requires exactly one V1 `Merge` keyed by the handle and key from `CoinInfo`, unchanged mutable reference bytes, no ordinary resource writes and no delayed-field/exchange changes. It materializes through the original V1 resolver against the original pinned state-row inclusion. The report is BCS `(b"RVAGGV01", root, encoded_key_bytes, magnitude:u128, max:u128, min_achieved_negative:u128, max_achieved_positive:u128, min_overflow_positive:Option<u128>, max_underflow_negative:Option<u128>, before:StateValue, after:StateValue, write:WriteOp)`. The magnitude represents a negative delta only.

For the supported `agent_pay` fixture, [the full native oracle](https://github.com/junhoyeo/ranvier/pull/92) ran the signed script after the prologue, then materialized its one V1 delta and compared the write to the canonical output. `fixture/reference.bcs` encodes its matching key, `-17`, max `u128::MAX`, achieved `[-17,0]`, no overflow/underflow, metadata-absent supply values `100000166` and `100000149`, and write BCS `011095e1f505000000000000000000000000`. This is a checked reference for the V1 effect only. The full native and scoped guest programs need not have the same total gas.

From this directory with the pinned Aptos checkout, a new output directory, and the [packed prologue input](../../transaction-prologue/README.md):

```sh
python3 ../prepare.py "$APTOS_CORE"
python3 ../../transaction-prologue/prepare.py "$APTOS_CORE"
R=../../pinned-state-row/fixture/before.root
W=../../pinned-state-row/fixture/before.witness
cargo +1.97.1 run --locked -- "$R" "$PROLOGUE_INPUT" fixture/coin-info.bcs "$W" "$D/host.bcs"
cmp "$D/host.bcs" fixture/reference.bcs
# Set SP1 compiler/flags as in ../../move-core-session/README.md.
cargo +1.97.1 build --release --locked --target riscv64im-succinct-zkvm-elf
"$HOST" "$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-v1-sub-qualification" "$D/rv64.bcs" "$R" "$PROLOGUE_INPUT" fixture/coin-info.bcs "$W"
cmp "$D/rv64.bcs" fixture/reference.bcs
```

The two openings are different formats. `coin-info.bcs` contains the existing compact resource witness; `before.witness` contains the full persisted V1 cell and the original native sparse-Merkle proof. Passing the after-state opening under the before root must fail before public output.
