# Authenticated gas setting for the first signer native

The [payment script's first native](../move-core-session/MODULE-LINK.md) is `0x1::signer::borrow_address`. Its pinned implementation charges `SIGNER_BORROW_ADDRESS_BASE` before calling `SignerRef::borrow_signer`. This guest evaluates that **one gas expression** against the actual parent; it does not invoke the signer native, create a signer or compute a transaction fee.

The separate [preliminary gas diagnostic](LEGACY-GAS.md) checks a typed signed legacy transaction against this schedule. It does not use the signer base charge as a transaction fee.

## Which code ran

* **Native host:** [`signer_gas_witness`](../../crates/ranvier-aptos-executor/examples/signer_gas_witness.rs) opens four required resources from the same version-9 parent using the native Aptos types and `SparseMerkleProof::verify`: `GasScheduleV2`, `Features`, `ChainId` and `ConfigurationResource`. As in the pinned default VM environment, timed features use the last **reconfiguration** timestamp, not the transaction expiry or wall clock. The exporter uses the real `SafeNativeBuilder` and `aptos_move_stdlib::natives::all_natives` and checks that the resulting native function table contains exactly one `0x1::signer::borrow_address`. It does not call this function. If a required resource is absent it fails instead of using defaults. This fixture has no timed-feature override.
* **RV64 guest:** verifies the inclusion of `0x1::gas_schedule::GasScheduleV2` at `0x1` against the supplied 32-byte root. It then parses the resource and uses the upstream `AptosGasParameters::from_on_chain_gas_schedule` and `SIGNER_BORROW_ADDRESS_BASE.evaluate`. A consumer must know which root it intends. The guest cannot use an unrelated proven value or a cost supplied by the host. It does not load `Features`, build the native function table, or charge gas to an account.

The complete signer factory still does not compile on RV64. A separate target check of the exact `aptos-move-stdlib` and `aptos-native-interface` (with #66's host-entropy dependency partition) stopped in `mio 1.2.5`. Even without `aptos-vm` or the Ranvier adapter, the dependency path includes `aptos-types → aptos-dkg → aptos-runtimes → tokio → mio` and `aptos-types → poem-openapi → poem` (HTTP). This check did **not** reach native execution. No networking or native functions were mocked.

The smaller `aptos-gas-schedule` itself normally depends on `rand 0.7.3`, whose `getrandom 0.1.16` does not support this target. Its only use of `rand` in the pinned Rust source is in `#[cfg(feature = "testing")]` gas-parameter generation. `port/aptos-gas-schedule/Cargo.toml` makes that dependency optional under the existing `testing` feature and resolves inherited workspace dependencies at the same revision. `prepare.sh` extracts the original Rust sources from the pinned Git tree, refuses a changed existing tree, and never edits global caches. There are no guest entropy replacements or gas-table changes.

## Reproduce

From here, point `APTOS_CORE` at a Git checkout containing the project's Aptos revision, then run:

```sh
bash prepare.sh "$APTOS_CORE"
cargo +1.97.1 test --locked --lib
```

Regenerate the fixture from the [native parent after A](../../docs/evidence/sp1-guest-dependency.md#signed-local-reference-inputs-native-vm-only) from `crates/ranvier-aptos-executor`:

```sh
ROOT=cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a
cargo +1.90.0 run --locked --example signer_gas_witness -- "$D/after-a.bcs" "$ROOT" "$D/gas-schedule-v2-read.bcs"
```

Use the [SP1 RV64 compiler and flags](../move-core-session/README.md#reproduce) and [execute-only host](https://github.com/junhoyeo/ranvier/tree/8d56523/proofs/execute-host). From this crate:

```sh
cargo +1.97.1 build --release --locked --target riscv64im-succinct-zkvm-elf
ELF="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-authenticated-signer-gas"
"$HOST" "$ELF" "$D/new-report.bcs" ../move-core-session/fixture/payment-loader/parent-root.bin fixture/gas-schedule-v2-read.bcs
```

The 23,563-byte witness contains the persisted value and 10 siblings. Its 23,235-byte payload decoded to gas feature version **43**. Native and guest both evaluated **735 internal gas units** for the base expression. The 56 public bytes are BCS `(b"RVSGAS01", root: [u8;32], feature_version: u64, base_internal_gas: u64)`; the SP1 execution counter was 4,607,536. Giving this program the valid `aptos_coin` module witness from the same parent exited 1 with no public bytes. There is no SP1 proof or program key. In particular, 735 is neither an APT-denominated cost nor evidence that the native succeeded.
