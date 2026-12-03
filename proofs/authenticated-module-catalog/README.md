# Open a catalog of Aptos module witnesses

`verify_module_catalog(&root, &input)` returns a `BTreeMap<ModuleId, &[u8]>` borrowing module bytecode from the input. Supply the parent root from the caller's trusted context. The library checks every entry with [`verify_module_read`](../authenticated-module-read), which derives the physical code key from the ID and authenticates the entire persisted `StateValue`, including its metadata. There is no separately supplied payload, module metadata, key hash, or root in the catalog.

**Inclusion is not completeness.** The native exporter enumerates *all* code keys in its snapshot. The library does not prove that the sender included every code key. A missing ID must fail a required loader read; it cannot establish non-inclusion. For module metadata, deserialize the authenticated bytes, not another input. The library authenticates storage bytes; it does not replace the Move loader's bytecode checks.

## Wire format and exporter

The wire format is BCS `Vec<(ModuleId, (Vec<u8>, Vec<[u8; 32]>))>`, in strictly increasing Rust `ModuleId` order. Duplicate and out-of-order IDs are rejected. Each inner tuple contains canonical persisted `StateValue` BCS and the sparse Merkle sibling hashes from root to leaf. This is a **sequence**, not a BCS map (BCS orders map keys by their serialized bytes).

From `crates/ranvier-aptos-executor`, with the [local after-A snapshot](../../docs/evidence/sp1-guest-dependency.md) in `$D`:

```sh
ROOT=cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a
cargo +1.90.0 run --locked --example export_module_witnesses -- \
  "$D/after-a.bcs" "$ROOT" "$D/after-a-module-witnesses.bcs"
```

The [exporter](../../crates/ranvier-aptos-executor/examples/export_module_witnesses.rs) checks the snapshot's recomputed root, reconstructs all sibling paths in a single traversal, checks each module's declared ID against its storage key, and calls the pinned Aptos `SparseMerkleProof::verify` for each module. The output path must not already exist. Version 9 of the local after-A parent produced 161 openings, 583,101 bytes, SHA-256 `3c688b1a08e837f2474c248d13358f3c77afe36645b0b8a153409491f4545f0b`.

## Qualification, not a transition proof

From this crate, run `cargo test --locked --lib`. The `after_a_catalog` example pins the fixture root and emits a BCS map of verified `(ModuleId, module bytes)` pairs for direct comparison with the native `export_module_catalog` oracle. That map is output for comparison only; it is not a new witness. On a regular host:

```sh
cargo run --locked --example after_a_catalog < "$D/after-a-module-witnesses.bcs" > "$D/verified.bcs"
cmp "$D/verified.bcs" "$D/after-a-modules.bcs"
```

With the [SP1 6.10.0 compiler, flags and execution-only host](../authenticated-module-read/README.md#reproduce):

```sh
target=riscv64im-succinct-zkvm-elf
cargo +1.97.1 build --locked --release --target "$target" --example after_a_catalog
"$HOST" "$CARGO_TARGET_DIR/$target/release/examples/after_a_catalog" \
  "$D/verified-guest.bcs" "$D/after-a-module-witnesses.bcs"
cmp "$D/verified-guest.bcs" "$D/after-a-modules.bcs"
```

The RV64 run returned all 533,788 projected bytes, identical to the native oracle. The measured `global_clk` was 100,808,428 including public output. Changing the final sibling byte caused a root mismatch and zero public bytes. This example executes no Move transaction or prologue and produces no proof.
