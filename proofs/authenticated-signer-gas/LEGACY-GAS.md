# Preliminary gas bounds for a signed legacy script

`check-legacy-gas` runs the ordinary size, maximum gas, minimum intrinsic gas, and lower and upper gas price checks on SP1 RV64. It accepts canonical signed legacy Script/Ed25519 transactions with **nonzero sequence numbers**, not a host-supplied length, gas price, script hash or governance flag. The library consumes the immutable result of `precheck_signed_script`. The root, raw BCS size, authentication key and signed transaction digest are fixed by that precheck.

This is a **limited port of the five predicates** in pinned [`aptos-vm/src/gas.rs::check_gas`](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/aptos-vm/src/gas.rs), in upstream error order. It is not a call to the full `aptos-vm` crate in the guest. In detail:

* The account proof and signature bind the legacy sender, sequence and signed fields. The measured length is the serialized **raw transaction**, not the script, signed transaction, signing domain or batch. It is the length of the verified signing message minus its 32-byte domain digest. On the native host `TransactionMetadata::new` uses `SignedTransaction::raw_txn_bytes_len()`.
* The guest opens the direct `0x1::aptos_governance::ApprovedExecutionHashes` resource at `0x1` and tests SHA3-256 of the signed script code against its entries as in `is_approved_gov_script`. This fixture proves a present, empty list. Absent or unproven configuration is **unsupported**, not evidence that a script is unapproved. An approved script is unsupported, not invalid under Aptos rules.
* The [authenticated gas schedule](README.md) supplies every gas parameter. Intrinsic gas calculation, expression evaluation, and conversion to external gas units with upward rounding are unmodified upstream Rust. A legacy Ed25519 authenticator cannot incur the keyless surcharge. There is no schedule or feature-version override.
* The `should_create_account_resource` branch in the pin requires `SequenceNumber(0)` before it can access storage. This guest excludes that case, rather than returning a VM rejection for it. There is no independent fee payer in this input format.

**No affordability check, production gas meter, fee debit, signer creation, complete prologue or payment runs in this guest.** A successful report is not a transaction status. The caller must know both the expected root and signed transaction hash. There is no proof or settlement key.

## Native differential on the version-9 parent after A

The [native control exporter](../../crates/ranvier-aptos-executor/examples/legacy_gas_controls.rs) computes its report independently using the pinned Aptos `SignedTransaction`, `TransactionMetadata`, `ApprovedExecutionHashes`, `GasScheduleV2` and gas algebra. It also executes the unmodified complete native VM on the original `b-alt` transaction and five re-signed controls from the deterministic local `vault_smoke` agent. Every case starts at the same parent. None are submitted to any network.

| Input | Full native VM | SP1 preliminary check |
| --- | --- | --- |
| Original `b-alt` | `success` | 112 bytes, exact match to native preliminary report |
| Oversized signed argument | `discard:EXCEEDED_MAX_TRANSACTION_SIZE` | Same reason, no output |
| Max gas one above configured maximum | `discard:MAX_GAS_UNITS_EXCEEDS_MAX_GAS_UNITS_BOUND` | Same reason, no output |
| Max gas one below rounded intrinsic | `discard:MAX_GAS_UNITS_BELOW_MIN_TRANSACTION_GAS_UNITS` | Same reason, no output |
| Price one below configured minimum | `discard:GAS_UNIT_PRICE_BELOW_MIN_BOUND` | Same reason, no output |
| Price one above configured maximum | `discard:GAS_UNIT_PRICE_ABOVE_MAX_BOUND` | Same reason, no output |

The `b-alt` record is BCS `(b"RVLGAS01", root: [u8;32], sha3_256(signed_bcs): [u8;32], version: u64, raw_size: u64, max_gas: u64, gas_price: u64, minimum_gas: u64)`. Its SHA-256 is `244362649ced8bfa1f17d085de108786393b07973d0e568fbbacb5578860e1b6`. Gas feature **43**, **477 raw bytes** (576 signed), **500,000** maximum units, price **100** and **3** rounded minimum gas units. SP1 reported `global_clk=5944469`. The five signed negatives and three wrong-context inputs (different root, schedule witness for approvals, approval witness for schedule) each exited 1 with zero public bytes. These are guest failures; an Aptos discard is measured only in the native VM column.

## Reproduce

Set `D` to a fresh scratch directory containing the [native after-A snapshot](../../docs/evidence/sp1-guest-dependency.md#signed-local-reference-inputs-native-vm-only). From `crates/ranvier-aptos-executor`:

```sh
ROOT=cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a
cargo +1.90.0 run --locked --example legacy_gas_controls -- "$D/after-a.bcs" "$ROOT" "$D/controls"
```

From `proofs/authenticated-signer-gas`, using the [pinned RV64 compiler flags and execute-only host](../move-core-session/AUTHENTICATED-LINK.md#reproduce-the-measured-fixture):

```sh
bash prepare.sh "$APTOS_CORE"
cargo +1.97.1 test --locked --lib
# Set RV64 RUSTC and RUSTFLAGS only for the next build, not for the native tests.
cargo +1.97.1 build --locked --release --target riscv64im-succinct-zkvm-elf --bin check-legacy-gas
ELF="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/check-legacy-gas"
R=../move-core-session/fixture/payment-loader/parent-root.bin
A=../authenticated-module-read/fixture/account-read.bcs
G=fixture/gas-schedule-v2-read.bcs
P="$D/controls/approved.witness.bcs"
cmp "$P" fixture/approved-execution-hashes-read.bcs
"$HOST" "$ELF" "$D/new-guest.public" "$R" "$D/controls/b-alt.signed.bcs" "$A" "$G" "$P"
cmp "$D/new-guest.public" "$D/controls/native.public"
```

For each rejection, replace `b-alt.signed.bcs` with `too-large`, `high-max`, `low-max`, `low-price`, or `high-price` followed by `.signed.bcs`, and use a fresh output path. The host prints the reason and must not create that path.
