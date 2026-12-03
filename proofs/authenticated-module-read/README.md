# Authenticated Aptos module read

For authenticated present/absent resources and table rows on the payment path, see [State reads](STATE_READS.md).

For the separately typed sender resource read, see [Read the sender’s Aptos Account resource](ACCOUNT.md).

`verify_module_read(root, module_id, persisted_value, siblings)` returns a borrowed slice of module bytes **only after** checking inclusion. Pass a parent root from the caller’s trusted context and the module ID actually requested by the loader. Neither belongs to the witness. The SP1 qualification binary fixes these inputs to the local after-A oracle root and `0xa11ce::payment_vault`; its public output is the raw module, not a transition statement. This does not verify a ledger signature, run Move, authenticate the rest of the VM's reads, or prove a payment. Do not register this program for settlement.

## Wire and reference

The single input record is BCS `(Vec<u8>, Vec<[u8; 32]>)`: canonical **persisted StateValue BCS**, then sibling hashes in root-to-leaf order. There is no independent hash of the requested leaf in this format. The verifier derives the physical [StateKey](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/types/src/state_store/state_key/inner.rs) for `AccessPath::code_access_path(module_id)`, hashes the whole [persisted value](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/types/src/state_store/state_value.rs) including its variant, byte length and metadata, and reconstructs the leaf. It folds at most 256 siblings using the key bits (most significant first from the root) and the pinned Aptos hash domains. This is the inclusion case of [`SparseMerkleProof::verify`](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/types/src/proof/definition.rs); it does not support non-inclusion or partial proofs.

The [native exporter](../../crates/ranvier-aptos-executor/examples/module_read_witness.rs) takes a complete native snapshot. `decode_snapshot` recomputes the Aptos scratchpad root. Before writing a new witness file, the exporter checks the supplied root, uses the pinned `StateKey` and `StateValue` hashes for every live row, then calls the upstream `SparseMerkleProof::verify` on the selected value.

## Reproduce

Run `cargo test --locked --lib` here to exercise the committed witness, including rejection of changed address, name, root, module bytes, metadata, sibling order and excess depth. To regenerate the witness, [materialize the after-A native snapshot](../../docs/evidence/sp1-guest-dependency.md) and run from `crates/ranvier-aptos-executor`:

```sh
ROOT=cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a
cargo +1.90.0 run --locked --example module_read_witness --   "$D/after-a.bcs" "$ROOT" 0xa11ce::payment_vault "$D/payment-vault-read.bcs"
cmp "$D/payment-vault-read.bcs" ../../proofs/authenticated-module-read/fixture/payment-vault-read.bcs
```

The committed fixture comes from native parent version 9, chain 4, 263 live keys (parent file SHA-256 `1ba006370e7bc274b1342f2e7d9ad9c59ff43799223472a51d1f85dbcd9e36fe`). The witness contains a 4,398-byte persisted value and 12 siblings, 4,785 bytes total. Upstream hashes: key `f1a3c0f916ae6fce78651ffee66d844097bddfe5c9b48d7a2241385180ceaaaa`, value `4152b307bc0c3b7a116555bf6035bacb6356f87b963c4b1c06d555fa70a420cd`.

Use the [SP1 6.10.0 RV64 compiler and flags](../../docs/evidence/sp1-guest-dependency.md#real-sp1-entrypoint-static-verifier-links-full-transition-does-not). From this crate:

```sh
cargo +1.97.1 build --locked --release --target riscv64im-succinct-zkvm-elf
ELF="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/check-module-read"
"$HOST" "$ELF" "$D/module.mv" fixture/payment-vault-read.bcs
```

`HOST` is the [SP1 execution-only host](https://github.com/junhoyeo/ranvier/tree/8d56523/proofs/execute-host); it writes a new file only on exit 0. In the measured run the interpreter returned all 4,370 module bytes, byte-identical to the after-A native SQLite StateValue payload (SHA3-256 `a86fa4ce207070ba114100ec552ecfa5d0676e82dd53dc16d6d6aba2e04d20ea`). `global_clk` was 733,789; this is an SP1 execution counter, not Move gas or proving time. Flipping one metadata byte or supplying the valid `0x1::aptos_coin` witness from the same root exited 1 with an inclusion root mismatch and no public file. No SP1 proof or program key was generated.
