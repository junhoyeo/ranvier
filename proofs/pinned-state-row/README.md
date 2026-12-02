# Authenticated persisted Aptos table rows on SP1 RV64

The V1 supply resolver needs the real table key and the entire `StateValue`, not just a decoded `u128`. `read_table_value(root, expected_key, witness)` returns the pinned `StateValue`, including its original storage metadata. The caller must select the expected key and root; neither is derived from the witness. The read fails for non-table keys, a missing inclusion, noncanonical metadata, a key/value mismatch, or a wrong root. It does not interpret the value or synthesize a delta, ID, change set, or write.

## Source boundary

[`prepare.py`](prepare.py) extracts sources from Git objects at `e33e3c1b9e8c4780b488df66fed58ee990de8b16` and refuses to replace modified output. It preserves:

- `StateKey::table_item`, `TableHandle`, `StateKeyInner::encode` and the original `StateKeyRegistry` (including its locks, interning and key equality). A table's physical key is a tag byte, BCS handle, and raw item key bytes. The registry hashes these physical bytes, **not** the BCS encoding of the `StateKey` enum.
- `StateValue` and its persisted serde representations; optional metadata, legacy and V1 deposits, creation time, canonicalization, and original rapid-hash equality optimization. A V1 metadata object with zero byte deposit serializes back as V0; accepting a different wire representation would hash the wrong persisted bytes. The read checks canonical reserialization before verification.
- The original `aptos_crypto::hash` functions (`HashValue`, SHA3, domain separators), native `aptos-crypto-derive` macros, SMT nodes and `SparseMerkleProof::verify`. The native proof authenticates the original `StateValue::hash()` at the original `StateKey::hash()`.

The projection omits hash random-generation methods, test fuzz generators, prefix queries, config-registry/table-extension adapters, DB chunks and stale indexes, and proof types unrelated to this SMT read. It does not link the `aptos-types` crate or delayed-field runtime. `ranvier-pinned-state-row` exposes the selected types under their original module paths, including `state_store::state_value::{StateValue, StateValueMetadata, PersistedStateValueMetadata}`. Hash examples import this crate by its local name in doctests.

## Actual V1 supply row

The [native fixture exporter](../../crates/ranvier-aptos-executor/examples/persisted_supply_row.rs) selects the key from `CoinInfo<AptosCoin>` at the verified version-9 parent. It runs the signed `b-alt` in the full native VM, applies all native outputs, recomputes the post-state root and verifies both native SMT inclusions. For an independent cross-check we passed its full output to the [native aggregator V1 oracle](https://github.com/junhoyeo/ranvier/blob/93a1990/crates/ranvier-aptos-executor/examples/native_aggregator_v1.rs). The original `Merge(-17)` materialized into a write identical to the native output. Its physical key and both persisted BCS values matched the guest records.

| Inclusion | Persisted `StateValue` BCS | Native and RV64 report SHA-256 |
| --- | --- | --- |
| Version 9, after A | `0010a6e1f505000000000000000000000000` | `a02e82b7bf6123795087605482cb1cead9042e31d6d48343488d261df9971f4a` |
| Version 10, after `b-alt` | `001095e1f505000000000000000000000000` | `e53e8de5b6f5ce82d9aa23e2e2dd54cf0a91fdcabf6aebb4a7ef497304f165af` |

Both values have **no metadata** in this fixture; their data encodes 100000166 and 100000149. The physical key hash is `6e4b28d40f98a106a65163530924c0dcb40c1349d3aa915d108b4d6cfc1ddb19`. On the final measured ELF, both 188-byte reports took `global_clk=248687`. The output is BCS `(b"RVSTBL01", root: [u8;32], physical_key_bytes, key_hash, value_hash, StateValue)`. Changing only metadata, corrupting the proof's leaf value hash, using another item key, or using the post-root with the pre-witness each failed on RV64 with no public bytes. Separate single-leaf unit vectors check real V0 and V1 metadata fields and reject noncanonical V1-with-zero-byte-deposit encodings. These are unit vectors, not observed on-chain rows.

**Two authenticated reads are not a transition.** The guest performs no subtraction and does not prove that the post-root follows from the pre-root. Neither a full aggregator resolver, execution of `native_sub`, nor a `WriteOp`, payment output or proof is produced here.

## Reproduce

For the existing committed witnesses, from `proofs/pinned-state-row`:

```sh
python3 prepare.py "$APTOS_CORE"
cargo +1.97.1 test --locked
# Set RV64 RUSTC and RUSTFLAGS only for this build.
cargo +1.97.1 build --locked --release --target riscv64im-succinct-zkvm-elf
ELF="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-pinned-state-row"
"$HOST" "$ELF" "$D/new-before.bcs" fixture/before.root fixture/handle.bcs fixture/key.bin fixture/before.witness
cmp "$D/new-before.bcs" fixture/before.public
```

Repeat using `after` instead of `before`. The witness is BCS `(persisted_state_value_bytes, SparseMerkleProof)`; roots and `.bin` item keys are raw bytes. See [execute host and compiler flags](../move-core-session/AUTHENTICATED-LINK.md#reproduce-the-measured-fixture).

Regenerate from `crates/ranvier-aptos-executor`, using the [native after-A snapshot](../../docs/evidence/sp1-guest-dependency.md#signed-local-reference-inputs-native-vm-only):

```sh
ROOT=cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a
S=../../proofs/signed-account-precheck/fixtures/agent_pay.signed.bcs
cargo +1.90.0 run --locked --example persisted_supply_row -- "$D/after-a.bcs" "$ROOT" "$S" "$D/new-rows"
```
