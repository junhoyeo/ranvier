# Payment reaches the native APT supply decrement

> Historical qualification ([#96](https://github.com/junhoyeo/ranvier/pull/96)). The next integration [runs the original V1 callback and stops at V2](V1-PAYMENT.md). Use its extra V1 witness argument for the current binary.

This extends the [metered body diagnostic](PAYMENT-BODY.md). On the supported legacy, single-payer path, the guest registers the original pinned [`type_info::type_of` and `type_name`](../type-info-native/README.md). It does not register `chain_id_internal` without its complete transaction context. Type reflection executes in the actual Move VM with the production gas meter. The proof directory cannot tell the native which reflected type to return.

With the five supply/recipient reads in [PAYMENT-SUPPLY.md](../move-core-session/PAYMENT-SUPPLY.md), plus the conversion map and paired APT table entry, both host and SP1 execute beyond the earlier `type_of` failure. `CoinConversionMap` at `0x1` contains the real table handle, and the `AptosCoin` key selects the paired metadata object at `0xa`. In the real SP1 run the next unresolved function was **`0x1::aggregator::sub`**, index 4. The guest exited 1 at `global_clk=402986752` and committed no bytes. This is not `MoveAbort`, a successful user body, or a transaction output. Supplying more proofs alone does not install a native implementation.

## Reproduce

Run `python3 prepare.py "$APTOS_CORE"` here, then follow [the prologue instructions](README.md#reproduce) to obtain the signed agent input (`$D/agent.bcs`, the default from `pack_fixture.py`), root and execution host. From this directory:

```sh
cargo +1.97.1 build --locked --example extend_witnesses
# Set EXTEND to the host .../debug/examples/extend_witnesses just built.
python3 extend_supply.py "$EXTEND" "$D/agent-reads.bcs"
cargo +1.97.1 run --locked --bin payment-body -- "$ROOT" "$D/agent.bcs" "$D/agent-reads.bcs" "$D/new-native-output.bcs"
```

The last command is expected to fail at `MISSING_DEPENDENCY` without an output file. Build the RV64 `payment-body` ELF using the pinned [compiler and flags](../move-core-session/README.md#reproduce); run `"$HOST" "$ELF" "$D/new-guest-output.bcs" "$ROOT" "$D/agent.bcs" "$D/agent-reads.bcs"` for the same check. A positive control is the separately signed owner [abort 201](PAYMENT-BODY.md), not a completed payment. Compared with the partial directory, `extend_supply.py` adds the actual conversion-map resource, its type-keyed table opening, `CoinInfo`, the V1 supply table cell, the metadata group and the recipient's primary-store group. These are candidate read proofs; each lookup is required to select its own key from the running Move VM. Inputs after the missing native are available but are not claimed to have been consumed by this run.

## Why the supply cannot just be subtracted

* **V1:** The [full native Aptos reference](../../crates/ranvier-aptos-executor/examples/native_aggregator_v1.rs) observed the original `sub(17)` put one `Merge(Negative(17))` into the aggregator change set before materialization, with limit `u128::MAX`, bounded history `[-17, 0]` and zero V1 writes. The real native materializer then read the committed base **100,000,166**, applied the delta and produced **100,000,149**. Before and after metadata were absent. The resulting WriteOp BCS `011095e1f505000000000000000000000000` exactly matches the V1 row in the canonical full `b-alt` output. An eager guest-side subtraction or a caller-supplied `DeltaOp` would not reproduce the actual session. The original native/context, typed state and conversion path remain required.
* **V2:** The APT metadata group contains `ConcurrentSupply`, not plain `Supply`. The [two instrumented native executions](../../docs/evidence/native-delayed-field-exchange/README.md) allocated distinct internal IDs with width 16. They independently lifted a concrete value, recorded `+17` during minting and `−43,400` during fee settlement, and exchanged back into storage: `18,446,744,073,708,746,249 → 18,446,744,073,708,702,866`. The reserialized metadata group retained absent storage metadata; the recipient's group retained present zero metadata. Four additional uninstrumented canonical sequential process runs on this parent all returned 2,898 identical output bytes (SHA3-256 `9b014a34149755c6c27c4a42ef42242b587f010c88114e61fec08bb5a0add61b`) and root `9d6fb9d5d2330d239b743da5cd0fa5e11fe8e055c9a931880048e3cdd554be73`. This is a fixture comparison, **not** proof of seed independence and not guest output. The work does not change the allocator, trust a seed/temporary ID supplied by the host, strip metadata, or treat persisted `u128` bytes as a delayed-field ID.
