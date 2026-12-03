# Present and absent reads at the same Aptos root

`verify_state_read(root, key, witness)` opens a `ReadKey::Resource(address, struct_tag)` or `ReadKey::TableItem(handle, encoded_key)`. The **caller**, not the witness, selects all three parts of the query: root, storage key type and logical address/key. The handle for a dependent table lookup must come from the preceding authenticated value. The physical table key is `0x01 || handle || encoded_key`, without a second BCS vector length on `encoded_key`.

| Result | Meaning to a resolver |
| --- | --- |
| `Ok(Some(data))` | The canonical persisted `StateValue`, including metadata, authenticated; return the data bytes. |
| `Ok(None)` | The requested state key is proven absent. |
| `Err(..)` | Missing witness, malformed value or invalid proof. Fail the read; do **not** return absence or invent a value. |

BCS input is a [`StateReadWitness`](src/read_witness.rs). Variant 0 is `Present(persisted_value_bcs, siblings)`; variant 1 is `Absent(optional_neighbor, siblings)`. The neighbor is `(key_hash, value_hash)`, each exactly 32 bytes. For non-inclusion its value bytes are not returned or trusted: its leaf hash authenticates the boundary of the search. Siblings are fixed `[u8;32]` hashes, in root-to-leaf order in both variants. Earlier inclusion-only entrypoints and their original tuple wire format are unchanged.

Absent keys either terminate at Aptos’s literal empty-subtree hash, or at a different compressed leaf. For the latter the neighbor must share at least `siblings.len()` leading bits with the requested key. An inclusion leaf at the requested key never proves absence. Both variants share the existing bounded fold to the same externally selected root. This matches the [pinned full-depth sparse proof verifier](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/types/src/proof/definition.rs); no partial-subtree roots are accepted.

## The actual b-alt read path

The after-A native parent (version 9) and reproduction steps are in [the module-read qualification](README.md). The test `actual_after_a_payment_read_chain` starts from the owner and agent of `b-alt.bcs` and decodes the verified payloads according to the [deployed vault and capability layouts](../../move/sources/payment_vault.move). The addresses below describe the measured reads, not an alternate source of table handles for a VM:

| Requested key | Native oracle and verifier | Siblings |
| --- | --- | ---: |
| `0x0` / `0x1::account::Account` | Absent, empty subtree | 8 |
| Signed agent / `Vault<AptosCoin>` | Absent, distinct neighbor | 8 |
| `0xa11ce` / `Vault<AptosCoin>` | Present, capability table `0x39add3bb743072eee23411cff97684260c32e51aa45b400020a7393ef0bbc92e` | 10 |
| Capability table / signed agent address | Present, used-nonce table `0xd0ae54285245fff49c3a8c07b148baf3387b2605e6a2ee78b7a4961def3dfe8a` | 7 |
| Used-nonce table / `0u64` | Present, stored capability ID `1` | 13 |
| Used-nonce table / `1u64` (b-alt nonce) | Absent, distinct neighbor | 8 |

From this crate run `cargo test --locked --lib`. From `crates/ranvier-aptos-executor`, export any of these reads with the same native helper used for inclusion. For example, with `D`/`ROOT` set as in [README](README.md#reproduce):

```sh
cargo +1.90.0 run --locked --example state_read_witness -- "$D/after-a.bcs" "$ROOT" resource 0xa11ce '0xa11ce::payment_vault::Vault<0x1::aptos_coin::AptosCoin>' "$D/vault.bcs"
printf '0100000000000000' | xxd -r -p > "$D/nonce1.key"
cargo +1.90.0 run --locked --example state_read_witness -- "$D/after-a.bcs" "$ROOT" table 0xd0ae54285245fff49c3a8c07b148baf3387b2605e6a2ee78b7a4961def3dfe8a "$D/nonce1.key" "$D/nonce-1.bcs"
```

The exporter recomputes the native root from the entire parent and calls Aptos `SparseMerkleProof::verify(root, key, value.as_ref())`, including `None` for negative lookups. The fixtures qualify reads needed by the real payment. They do not perform its Move checks, mutate a table, produce an authenticated state transition or replace VM execution.
