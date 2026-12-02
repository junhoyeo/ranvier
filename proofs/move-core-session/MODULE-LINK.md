# Load the payment script against a native snapshot's code catalog

`module-link` is a **loader diagnostic**, not a transaction executor. It runs the pinned core loader's `load_script`. No Move function body runs and no signer is created. Its BCS report binds the script hash, code-catalog hash and loader outcome. The outcome is not an Aptos transaction status or fee. Do not register this guest for settlement.

The host exporter uses the actual adapter's `decode_snapshot` (including canonical BCS, chain ID and root calculation), compares its root with the supplied expected root, and extracts `Path::Code` rows with pinned Aptos types. For each row it checks the address and module ID against the compiled module. The guest checks IDs again and loads the code into the pinned VM's in-memory module storage. **The guest binds the catalog bytes, not the native state root**: it does not have authenticated storage or prove the host export.

Build the offline exporter from `crates/ranvier-aptos-executor` with the adapter toolchain. Choose new output files:

```sh
cargo +1.90.0 run --locked --example export_module_catalog -- "$PARENT_BCS" "$EXPECTED_ROOT" "$CATALOG_BCS"
```

From `proofs/move-core-session`, run `cargo +1.97.1 run --locked --bin module-link -- "$CATALOG_BCS" "$SCRIPT_MV" "$NATIVE_REPORT"`. Build the same binary for the [guest toolchain](README.md#reproduce) and give the SP1 runner the two raw input records (catalog first, script second). Compare its public bytes to the native BCS report. Both `Linked` and `Rejected` are valid diagnostic results: check the status, not just the exit code. A malformed catalog or module identity mismatch panics rather than yielding a valid report.

## Fixture and results

For the [signed fixture](../../docs/evidence/sp1-guest-dependency.md#signed-local-reference-inputs-native-vm-only) `b-alt.bcs` (SHA3-256 `1446372db0ecb4fe299ed4f3a902faf4f904cafb8720aafe1609040b23f2aba5`), the extracted script is 311 bytes, SHA3-256 `cd4ac1bd979ede129ae4b8576a41174b4ebaf253b80182aa822b5c93d2eff685`. The catalog was exported from version 9, the parent after A at root `cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a`. Its 161 module rows occupy 533,788 BCS bytes (SHA3-256 `cdb88cff7fc6357c5721d88639a0b2981dbf4fa0559501554b495e585aef37ce`).

With the SP1 6.10.0 `MinimalExecutorRunner`, the exact public bytes matched the native diagnostic in both cases. The records encode `(domain: [u8;8], catalog_sha3: [u8;32], script_sha3: [u8;32], status)` with domain `RVMLNK01` and the enum in `src/bin/module-link.rs`.

| Catalog | Loader outcome | Public BCS bytes / SHA-256 | `global_clk` |
| --- | --- | --- | ---: |
| Complete | `Linked`; direct dependencies `0x1::aptos_coin`, `0xa11ce::payment_vault`; 7 parameters | 167 / `8683557dcdc600a9058b2c64f6f61b04a9c9ab15edfa282e7bb52128cc050742` | 133159335 |
| Same catalog without `0xa11ce::payment_vault` | `Rejected`; `LINKER_ERROR` (1081), no sub-status | 82 / `e9615150acf73b2d26e04d248b77599a18afab2faf9f7bab8ab45fb2ef3f2339` | 125167710 |

Both runs issued SP1's insecure-RNG warning. Neither authenticates a transaction, uses randomness for Move, reads account state, charges transaction fees, or produces a proof.

**First native required for execution.** CLI 7.11.1 disassembly of these module bytes shows that `agent_pay` calls `payment_vault::execute_payment<AptosCoin>`. Its first call is `0x1::signer::address_of`, before `exists<Vault>`. That calls native `borrow_address`. The [pinned Aptos implementation](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/framework/move-stdlib/src/natives/signer.rs) requires a real `SignerRef` and charges `SIGNER_BORROW_ADDRESS_BASE` through `SafeNativeContext`. This is a bytecode finding, not a recorded call: the loader stops before execution. A signature-only check does not create an authorized signer. Further execution needs the real account-bound signer, prologue, native gas configuration, and resource resolver; this diagnostic does not supply replacements.
