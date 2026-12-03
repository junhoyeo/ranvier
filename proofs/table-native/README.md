# Aptos table natives for the Move guest

Run `python3 prepare.py "$APTOS_CORE"`. It materializes the signer factory's existing builder/config/gas ports, then copies `aptos-move/framework/table-natives/src/lib.rs` **unchanged** from Aptos commit `e33e3c1b9e8c4780b488df66fed58ee990de8b16`. It refuses to overwrite changed source. This crate exports the original `table_natives`, `NativeTableContext` and `into_change_set` implementation. The handle, resolver and info types are re-exported from the pinned `move-table-extension`, not the native callbacks from that crate.

Register `table_natives(AccountAddress::ONE, &mut builder)`. Install `NativeTableContext::new(hash, &resolver)` in the session extensions. Supply an authenticated table resolver, and consume the extension with `into_change_set(&function_value_extension)` after execution. An unknown key is not authenticated absence. This crate does not supply an empty resolver or a default session ID.

## Which session hash?

`sequence_script_session_hash(SessionPhase::Txn, sender, sequence_number, script_code)` produces the payload session hash for a sequence-number `Script`. Use `SessionPhase::Prologue` / `Epilogue` for those phases. The caller must extract the fields from the checked signed transaction. The function cannot distinguish an authorized sender from an arbitrary address. There is no support for orderless, entry-function, or system transactions here.

The pinned `TransactionMetadata::new` hashes the script **code bytes** without arguments. `SessionId::txn_meta` stores the sender, sequence number, and resulting byte vector in `SessionId::Txn`. `SessionId::txn_hash` uses the BCS crypto hash of the entire enum: `SHA3-256(SHA3-256("APTOS::SessionId") || bcs(session))`. The supported variant indices are 0 (Txn), 3 (Prologue), and 4 (Epilogue). None is a hash of the signed BCS, raw transaction, or script alone. The unit test compares all three against the full `aptos-vm` methods on the signature-verified public agent payment fixture (sequence 1, script from `../move-core-session/fixture/payment-loader`).

```sh
cargo +1.97.1 test --locked
# With the compiler and flags from ../move-core-session/README.md:
cargo +1.97.1 build --lib --locked --release --target riscv64im-succinct-zkvm-elf
```

This is a library; compiling it does not execute a payload or measure gas.
