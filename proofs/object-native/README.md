# Object natives for the Move guest

`ranvier_object_native::object::{make_all, NativeObjectContext}` are the original Aptos framework factory and session extension, not host callbacks. Register `make_all(&builder)` at `0x1::object` and add `NativeObjectContext::default()` to the session's native extensions. This builds both `exists_at` and `create_user_derived_object_address_impl`. The consumer supplies the real state resolver, features, gas schedule and meter. This library does not create a signer, authenticate state, or execute a prologue.

```sh
python3 prepare.py "$APTOS_CORE"
cargo +1.97.1 test --locked
# With the SP1 compiler and flags from ../move-core-session/README.md:
cargo +1.97.1 build --lib --locked --release --target riscv64im-succinct-zkvm-elf
```

`prepare.py` first runs the [signer factory preparation](../signer-native-factory/README.md), so the builder, gas types and Move runtime have the same Cargo identities. It reads Git objects at Aptos revision `e33e3c1b9e8c4780b488df66fed58ee990de8b16`. The framework's `object.rs` is unchanged. The narrow `aptos_types` namespace inside this crate contains only address-derivation dependencies: the original `Scheme` enum, key layout, length, constructor, `object_address_from_object`, `from_preimage`, `account_address`, and their `HashValue` SHA3 implementation. These are extracted from `types/src/transaction/authenticator.rs` and `crates/aptos-crypto/src/hash.rs`; serialization/crypto derives and unrelated APIs are not included. The hasher uses the same `tiny-keccak` 2.0.2 and features as Aptos. Extraction refuses to overwrite changed files.

The native unit test compares the extracted methods with results from full, unmodified `aptos-types` at that pin. The reference decoded and signature-checked the public `agent_pay.signed.bcs` fixture (SHA-256 `8a26e93a369f6e24d8bdcc45303cd8162f3a0e726b7c29c23ea7c006e5614bb2`), then called `AuthenticationKey::object_address_from_object(&txn.sender(), &metadata).account_address()` with metadata address `0xa`, and again with the addresses reversed. Address derivation alone does not establish ownership, store balance, or payment validity. A library build is not evidence of VM execution or a proof.
