# Read the sender’s Aptos Account resource

`verify_account_read(root, sender, persisted_value, siblings)` derives only `StateKey::resource_typed::<AccountResource>(sender)`: `AccessPath` at `sender` with `Path::Resource(0x1::account::Account)` and no type arguments. The caller must supply the expected address and root independently of the witness. The function shares the [module verifier’s](README.md) value and SMT checks, then decodes the **entire** [pinned AccountResource BCS layout](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/types/src/account_config/resources/core_account.rs), including event handles and capability offers. It returns the stored authentication key and sequence number. It fails closed on absence, malformed BCS or a key other than 32 bytes. It never derives the stored key from the sender’s address.

This is a present-account lookup, not a signature check, account initialization or full Aptos prologue. A caller checking a legacy Ed25519 transaction must obtain the sender and sequence from the signed transaction, compare the stored key with the authentication key derived from the verified public key, and compare sequences. This fixture's key happens to equal its address; that equality is not required after key rotation. No rotation transaction was executed here.

## Native oracle and SP1 qualification

Use the [same complete after-A parent, root and setup as the module example](README.md#reproduce). From `crates/ranvier-aptos-executor`:

```sh
SENDER=0x8fe00e46afcea09f642e0f71c73b7b8a853c49283494ec1401a463dffd463cdb
cargo +1.90.0 run --locked --example account_read_witness -- \
  "$D/after-a.bcs" "$ROOT" "$SENDER" "$D/account-read.bcs"
```

The exporter constructs the key with the pinned native `StateKey::resource_typed::<AccountResource>`, verifies upstream `SparseMerkleProof::verify`, decodes the payload with native `AccountResource` and checks a canonical BCS round trip. At version 9 the native key hash was `b261fe56a09135a1b6c7116cdb1e76d70e63eb4e574c747f01eefd7848ccf549`, value hash `6f8b964c709b5555873c5f172522266a32f54280fbb614c6b3ec9071636f5eb3`. The 441-byte witness contains a 150-byte legacy persisted `StateValue` (147-byte resource payload) and 9 siblings. The module fixture in the same parent exercises a StateValue *with* metadata.

Build using the [same RV64 compiler, target and flags](README.md#reproduce). Supply two raw records: 32 address bytes, then the BCS witness. The qualification guest fixes the oracle root; it does not infer the expected address from the witness. From this crate:

```sh
printf '%s' "${SENDER#0x}" | xxd -r -p > "$D/sender.bin"
"$HOST" "$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/check-account-read" \
  "$D/account-fields.bin" "$D/sender.bin" fixture/account-read.bcs
```

At `global_clk=211969`, the SP1 interpreter returned 40 bytes: the native stored authentication key `8fe00e46afcea09f642e0f71c73b7b8a853c49283494ec1401a463dffd463cdb` and sequence `1` as little-endian `u64`. Replacing the requested sender with 32 zero bytes or changing one byte of the witnessed authentication key exited 1 with no public file. The library tests also reject a wrong root and a valid module witness passed as a resource witness. These bytes are for read qualification only, not a settlement statement. No proof or key was generated.
