# Owner Move abort: the fee matches, cleanup does not complete

`abort-fee` and `failure-epilogue` execute the [signed payment body](PAYMENT-BODY.md). Both require the real `0xa11ce::payment_vault` abort 201 and a nonzero signed sequence. Neither accepts a supplied abort, signer, meter balance or fee. They do not run the user body with the system meter.

In the [pinned failure path](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/aptos-vm/src/aptos_vm.rs), `failed_transaction_cleanup` classifies the original VM status. A Move abort is kept, subject to successful cleanup. A discard uses a discarded output without the failure epilogue. Retry is unreachable here. For this nonzero sequence `should_create_account_resource` is false, regardless of the default-account flag. No abort hook runs. The retained effects are from the successful system prologue, which in this case was empty. No failed user writes or native extensions become epilogue state. The native implementation can discard on a failed cleanup. A **guest implementation gap** is not such a native discard: these diagnostics fail closed instead of assigning it a ledger status.

### Meter checkpoint

At the owner abort, `abort-fee` checks the production meter's consistency and builds the pinned `FeeStatement` from the balance, external execution/IO gas and storage fee getters. Total gas is the signed maximum minus the external balance. The zero storage refund is the pin's rule for an aborted transaction, not an assumption about the maximum fee. No gas charge is estimated from instructions or from the balance difference in a later write set.

The single BCS record `(b"RVABFE01", parent_root, signed_sha3, sender, module_id, abort_code: u64, remaining: u64, FeeStatement)` is **not** a `TransactionOutput`. For the separate owner signature at the after-A root (version 9, gas feature 43), remaining gas was **499,995** of 500,000. The statement fields were **5** total gas units, **4** execution units, **1** IO unit, **0** storage octas and **0** refund. Raw signed SHA3-256: `abbdb61a201374dcda4fa209921041c6a30d072675dda97cf9cada798c4a5294`. The native build and RV64 emulator emitted identical 206-byte records, SHA-256 `e64724ffa74399b0289996323c00eeabf948f933d437ce4c2f583d61267ce630`.

The [native checker](../../crates/ranvier-aptos-executor/examples/compare_abort_fee.rs) decodes the independent, unmodified `Vec<TransactionOutput>` from the sequential Block-STM fixture. It compares the root and signed bytes with the checkpoint, the Move abort location/code with the kept status, and the measured statement with `try_extract_fee_statement()` and `gas_used()`. The caller must supply the native output for that transaction; the output alone does not authenticate the input. All fields compared equal for the 1,583-byte native output vector, SHA3-256 `941e8fe6e8b0eaa01c4b30d7a475864d17ad360043d0a4fed0c8d764f79d39a7`. Only the native executor produced that vector and its post-root.

### Failure epilogue and first missing implementation

`failure-epilogue` takes the retained signer from the validated transaction for both the sender and the single gas payer. It reopens the parent-state resolver with a fresh Move cache and native extensions, retaining the module store and traversal context. It invokes `0x1::transaction_validation::unified_epilogue_v2` with the [pin's unmetered system meter and argument order](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/aptos-vm/src/transaction_validation.rs). Regular sequence and non-simulation select the two false booleans. The payer is the owner of the actual separately signed transaction, not an authorized payment agent substituted after failure.

In RV64 the Move epilogue computed the 500-octa fee and called `transaction_fee::burn_fee`. The `0x1::transaction_fee::AptosFABurnCapabilities` read is proved present at `0x1`. The framework proceeded through `aptos_account::burn_from_fungible_store_for_gas` to `fungible_asset::decrease_supply`, offset 11 (`Exists<ConcurrentSupply>` at `0xa`). **The resolver rejects the required delayed-field layout.** A native inclusion proof for the whole `0xa` object group is available, but raw `ConcurrentSupply` bytes are not VM delayed-field IDs. No ID is guessed, no feature is disabled, and the missing operation does not become a Move abort. RV64 exited nonzero with zero public bytes. It did not finish the fee burn, advance the sender sequence, emit the fee event, squash/convert a `VMChangeSet`, produce a canonical transaction output or compute a post-root.

### Reproduce

Prepare sources and pack the owner input and `$D/owner-reads.bcs` as in [PAYMENT-BODY](PAYMENT-BODY.md#reproduce). From this crate, add the native burn-cap proof and existing APT metadata group opening:

```sh
ROOT=../move-core-session/fixture/payment-loader/parent-root.bin
cargo +1.97.1 run --locked --example extend_witnesses -- "$D/owner-reads.bcs" resource 0x1 \
  0x1::transaction_fee::AptosFABurnCapabilities fixture/apt-fa-burn-capabilities.bcs "$D/owner-cap.bcs"
cargo +1.97.1 run --locked --example extend_witnesses -- "$D/owner-cap.bcs" resource 0xa \
  0x1::object::ObjectGroup ../move-core-session/fixture/group-loader/apt-metadata-group.bcs "$D/epilogue-reads.bcs"
```

Run either binary with `ROOT SIGNED_INPUT STATE_READS NEW_REPORT` on a regular host. For SP1, build the two binaries with the [pinned RV64 flags](../move-core-session/README.md#reproduce), then:

```sh
ELFS="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release"
"$HOST" "$ELFS/abort-fee" "$D/fee.bcs" "$ROOT" "$D/owner.bcs" "$D/epilogue-reads.bcs"
"$HOST" "$ELFS/failure-epilogue" "$D/epilogue.bcs" "$ROOT" "$D/owner.bcs" "$D/epilogue-reads.bcs" # expected rejection
```

From `crates/ranvier-aptos-executor`, run `cargo +1.90.0 run --locked --example compare_abort_fee -- "$ROOT" "$SIGNED_OWNER" "$D/fee.bcs" "$NATIVE_OUTPUTS"` with absolute input paths. To regenerate the burn-cap opening, run the same crate's `state_read_witness` example with `PARENT_BCS ROOT_HEX resource 0x1 0x1::transaction_fee::AptosFABurnCapabilities NEW_PROOF`.
