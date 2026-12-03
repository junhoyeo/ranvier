# The production meter before validation (SP1 RV64)

The local `b-alt` transaction signs a maximum of **500,000** gas units. The pinned Aptos VM starts its meter with **60**: both account-abstraction feature flags are enabled at the version-9 parent, so the constructor receives `min(max_aa_gas, signed_max_gas)`. It has **60,000,000 internal units**, a memory quota of **10,000,000 abstract units**, and zero execution, I/O and storage usage. These are observations before validation. They are not the balance available at payload entry. The upstream VM may call `inject_balance` **after successful validation**; this guest does not.

`fresh_meter` accepts the immutable prechecked signed transaction plus direct inclusion witnesses for `GasScheduleV2`, `ApprovedExecutionHashes`, and `Features`. The standalone binary also verifies the signed legacy script and the sender account inclusion. It commits the parent root and SHA3-256 of the signed bytes. A consumer must independently know both. This diagnostic uses [the existing ordinary-script preliminary gas checks](../authenticated-signer-gas/LEGACY-GAS.md). The account-abstraction flags select a cap even though this transaction has a legacy Ed25519 authenticator.

## Code that ran

The [native reference](../../crates/ranvier-aptos-executor/examples/fresh_meter.rs) loads the full native parent, verifies its root, checks the signature, and passes the exact signed transaction to `AptosVM::execute_user_transaction_with_modified_gas_meter`. The observation closure receives the real production meter, records it and returns it unchanged. Native execution succeeds. The guest constructs a fresh `MemoryTrackedGasMeter<StandardGasMeter<StandardGasAlgebra<...>>>`; it does not execute the payload.

The [source partition](prepare.py) reads Git objects at `e33e3c1b9e8c4780b488df66fed58ee990de8b16` and refuses to replace modified output. Changes to the extracted sources are limited to these boundaries:

- `aptos-vm/src/gas.rs`: select the production type and `make_prod_gas_meter` constructor. The [standalone caller](src/lib.rs) selects the initial balance from authenticated data, following `execute_user_transaction_with_custom_gas_meter`. It passes the pin's `NoopBlockSynchronizationKillSwitch` for sequential execution, as the native observation entrypoint does; there is no parallel scheduler in this guest.
- `aptos-gas-meter` and `aptos-memory-usage-tracker`: retain all `move_vm_types::gas::{GasMeter, NativeGasMeter, DependencyGasMeter}` implementations, memory charging and all gas algebra methods. The logger-only overflow warning uses stderr. The memory tracker imports the same Move core address constant that `aptos_types` re-exports. The Aptos-specific trait, delegating wrapper and base meter omit their event/write I/O methods and the trait's `process_storage_fee_for_all`; those APIs are unavailable rather than free. This partition does **not** implement the full upstream Aptos gas trait.
- `aptos-vm-types`: retain the `DiskSpacePricing` selector and `ChangeSetConfigs::new` limits; omit fee computation and changeset validation. At feature version 43 the parent selects **V2 disk pricing** through refundable bytes and **V4 I/O pricing**. The guest only supports V4 (gas version >=12). At these versions upstream `IoPricing::new` performs **no** `StorageGasSchedule` read. The guest retains the V4 read expression, including 4-KiB page rounding, and transaction-byte I/O. Older I/O models and event/write pricing are not linked. The environment's table-native I/O adjustment only affects native-table parameters, not the `VMGasParameters` supplied to this constructor; this guest has no table native.

No mocked event or write, substitute gas table, unmetered payload, or zero-cost meter is used. A host unit test separately exhausts the observed heap quota and checks `MEMORY_LIMIT_EXCEEDED`; this is a test of the memory wrapper, not a charge on `b-alt`.

## Reproduce

Starting with the local [after-A snapshot](../../docs/evidence/sp1-guest-dependency.md#signed-local-reference-inputs-native-vm-only), run from `crates/ranvier-aptos-executor`:

```sh
ROOT=cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a
S=../../proofs/signed-account-precheck/fixtures/agent_pay.signed.bcs
cargo +1.90.0 run --locked --example fresh_meter -- "$D/after-a.bcs" "$ROOT" "$S" "$D/new-native.bcs" "$D/new-features.bcs"
```

From `proofs/legacy-production-meter`:

```sh
python3 prepare.py "$APTOS_CORE"
cargo +1.97.1 test --locked --lib
# Use SP1 6.10.0 RV64 RUSTC / RUSTFLAGS for this build only.
cargo +1.97.1 build --locked --release --target riscv64im-succinct-zkvm-elf
ELF="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-legacy-production-meter"
R=../move-core-session/fixture/payment-loader/parent-root.bin
S=../signed-account-precheck/fixtures/agent_pay.signed.bcs
A=../authenticated-module-read/fixture/account-read.bcs
G=../authenticated-signer-gas/fixture/gas-schedule-v2-read.bcs
P=../authenticated-signer-gas/fixture/approved-execution-hashes-read.bcs
"$HOST" "$ELF" "$D/new-guest.bcs" "$R" "$S" "$A" "$G" "$P" "$D/new-features.bcs"
cmp "$D/new-native.bcs" "$D/new-guest.bcs"
```

See the [pinned compiler flags and execute-only host](../move-core-session/AUTHENTICATED-LINK.md#reproduce-the-measured-fixture). On SP1 the measured run reported `global_clk=6171028` and emitted 140 bytes, SHA-256 `360a004725781e65bfa8c99a3d0054d5596d6f0166c44d5c56cbb3010646ef00`, identical to native. BCS fields: `RVGMTR01`, root, signed digest, version, external balance, internal balance, AA cap, configured memory quota, execution gas, I/O gas, storage fee, AA enabled, derivable AA enabled, I/O V4, disk V2. The eight numeric fields are `u64`. A different root, a signed max below intrinsic gas, or substituting an incorrect witness for schedule, approval or features each exited 1 without emitting public bytes.

There is no guest prologue execution, payload signer, charged transaction, post-validation balance injection, epilogue, fee debit, final state, proof or program key here.
