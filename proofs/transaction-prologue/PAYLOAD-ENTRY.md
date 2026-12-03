# Validate the arguments of the signed payment script

`ranvier_signed_transaction_prologue::validate_payment_entry` returns **serialized Move arguments**, not an executed payment. It does not establish authorization. The driver must retain the serialized sender used by this same transaction's successful system prologue, load the signed script using authenticated modules and a paid loader, and pass the resulting `LoadedFunction`, loader, meter and traversal context directly to the function. Neither a claimed account address nor the prologue report alone is authority to call a payload. The validator never creates a Move signer.

```rust
let args = validate_payment_entry(&tx, &serialized_sender, &loader, &func, &mut meter, &mut context)?;
```

## Boundary at Aptos `e33e3c1`

- The public API reads sender, chain, bytecode, type arguments and six payment arguments only from the immutable `PrecheckedScript`. It supports chain ID 4, exact committed `agent_pay.mv` bytes, zero type arguments and the typed `Address, U64, U64, Address, U64, U8Vector` argument variants. `Serialized` is not a shortcut. All other scripts and calls are outside this diagnostic. For this chain the pin's mainnet-only unstable-bytecode check takes no action.
- `owner_as_script()` must succeed. The validator reserializes the compiled **loaded owner** at its own bytecode version and compares the complete result with the signed bytes. It uses the original [event handle scan](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/aptos-vm/src/verifier/event_validation.rs) on that owner. This rejects a handle for `0x1::event::emit`, even as a closure; it does not claim that transitive modules are event-free.
- The loaded function must return nothing and take exactly `(&signer, address, u64, u64, address, u64, vector<u8>)`. The validator counts signer parameters, uses the loader's real type builder for substitution in both validation passes, checks counts, and rejects all unsupported parameter types. It verifies the retained bytes encode one master signer for the signed sender before reusing those same bytes. No independently supplied payment values or signer construction path exists in the public API.
- The validator calls the pin's `convert_txn_args` on the signed arguments. It retains the address and `u64` bytes. For `vector<u8>` it uses the original ULEB reader/writer and original per-element `read_n_bytes`, including its 1,000,000-byte cap and errors. Like the pin, it requires the cursor to consume the complete serialized argument. The signer precedes the six constructed values in the returned vector.
- The generic [pinned validator](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/aptos-vm/src/verifier/transaction_arg_validation.rs) can load and execute struct constructor functions. The exact accepted parameter types cannot enter that branch, including inside the byte vector. It is the constructor call that would need a `SessionExt`, a meter and traversal. No dummy session, synthetic constructor, replacement gas charge or native is used here. On the supported path typed substitution and byte reconstruction neither load dependencies nor charge gas. The upstream lazy/legacy argument-validation meter dispatch consequently cannot change the result. Loading the actual payload still has to use the production meter. No payload code runs here.

## Full native comparison

The [native example](../../crates/ranvier-aptos-executor/examples/native_payment_entry.rs) uses the independently pinned Aptos transaction decoder, [native signature validation and full Move prologue](../../crates/ranvier-aptos-executor/examples/native_prologue.rs). Only after that prologue and its empty effects check does the example receive a copy of its actual serialized sender argument. The example constructs a real production meter from the parent configuration with the signed payload budget, charges intrinsic gas, and loads the signed script. It compares the restricted argument validator with the **entire original function body** for `validate_combine_signer_and_txn_args`, using a real `SessionExt`, the real constructor feature selection, the same loaded function, and the same meter and traversal. No payment is executed. This comparison measures the argument-validation delta, not a complete transaction gas bill.

| Signed transaction, version-9 parent | Arguments matching byte for byte | SHA3-256 of BCS argument vector | Internal gas change in each validator |
| --- | ---: | --- | ---: |
| `agent_pay.signed.bcs` | 7 | `1c18431b200b475e700b522958966482e1b1dd7be98165a364f0ff5ac2b575f7` | 0 |
| `owner.signed.bcs` | 7 | `bf49da2feec8079806e8273c8fdbc29a3e238db015cc80cbea028445d814a3b0` | 0 |

Both comparisons also rejected a truncated sender encoding and a different loaded script. The separate library tests cover multibyte lengths, short data and trailing bytes. The library was built for `riscv64im-succinct-zkvm-elf`; this target alone does not claim an SP1 payload execution, policy decision, change set or fee settlement.

## Reproduce

Use the pinned Aptos checkout and local after-A snapshot from the [prologue diagnostic](README.md). `prepare.py` extracts the event and vector helpers, the complete native validator with only its three crate-local imports relocated, and the original native `SerializedSigners` container. The compile-time Cargo feature below only enables this prepared host comparison example; it does not select product or guest behavior.

```sh
python3 proofs/transaction-prologue/prepare.py "$APTOS_CORE"
cargo +1.97.1 test --locked --lib --manifest-path proofs/transaction-prologue/Cargo.toml
# Use the pinned SP1 compiler and flags for the RV64 library build.
cargo +1.97.1 build --release --locked --lib --target riscv64im-succinct-zkvm-elf --manifest-path proofs/transaction-prologue/Cargo.toml
cd crates/ranvier-aptos-executor
ROOT=cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a
S=../../proofs/signed-account-precheck/fixtures
cargo +1.90.0 run --locked --features prepared-entry-reference --example native_payment_entry -- "$AFTER_A_BCS" "$ROOT" "$S/agent_pay.signed.bcs"
cargo +1.90.0 run --locked --features prepared-entry-reference --example native_payment_entry -- "$AFTER_A_BCS" "$ROOT" "$S/owner.signed.bcs"
```
