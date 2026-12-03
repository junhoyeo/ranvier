# Signed payment script loading on SP1

`signed-payment-link` has five raw inputs: the selected 32-byte parent root, legacy signed transaction BCS, a sender account witness, a bundle of direct module witnesses, and a BCS directory of resource/table witnesses. There is **no separate script, sender, or payment argument input**. A consumer must independently select the root and signed transaction; the guest does not prove consensus or freshness.

1. The [typed precheck](../signed-account-precheck/src/lib.rs) decodes canonical BCS, verifies the Ed25519 signature, authenticates the sender's account under the root, and checks the stored authentication key and sequence number. It returns the signed script and fields, not a Move signer.
2. Before assigning payment argument names, the guest compares the script bytes with the committed [agent_pay.mv](fixture/payment-loader/agent_pay.mv) (SHA3-256 `cd4ac1bd979ede129ae4b8576a41174b4ebaf253b80182aa822b5c93d2eff685`). It requires no type arguments and exactly the six signed arguments of [agent_pay](../../move/scripts/agent_pay.move): `address, u64, u64, address, u64, vector<u8>`. The `&signer` parameter in the bytecode is not one of those arguments.
3. The [shared loader path](src/authenticated_link.rs) takes direct dependency IDs from the signed bytecode and authenticates their persisted values at **the same root**. It calls the pinned core loader using only that catalog. The guest requires a `Linked` result.
4. The [read-only storage adapter](src/payment_state.rs) implements the pinned `ResourceResolver` and `TableResolver` traits. It reads `Vault<AptosCoin>` at the signed owner, the capability at the signed sender, and its nonce row at the signed nonce. Each lookup uses the code catalog’s root. Both table handles come from verified BCS values. The guest commits only after all reads are verified. These calls exercise the traits directly, not a Move payment execution.

## Public record and measured result

The BCS record, in order, contains:

- `RVMSPL02` (8 bytes), parent root (32 bytes), SHA3-256 of the complete signed transaction BCS (32 bytes; **not** the Aptos transaction hash).
- Signed sender (address), sequence number, maximum gas, gas unit price, expiration timestamp in seconds (each `u64`), chain ID (`u8`). These are signed inputs, not fee calculations or prologue checks.
- Vault owner (address), capability ID (`u64`), nonce (`u64`), recipient (address), amount (`u64`), statement digest (`vector<u8>`). These are payment **arguments**, not an accepted payment or a verified statement.
- The nested [`RVMLNK01` loader report](MODULE-LINK.md), including catalog and script hashes, direct dependencies and loaded parameter count.

- The raw vault payload (`vector<u8>`), vault read size (`u64`), raw capability payload (`vector<u8>`), and used-nonce row (`Option<vector<u8>>`). The typed field positions for selecting table handles require the exact qualified payment module SHA3. These are reads, not a new state root or accepted payment.

The older four-input `RVMSPL01` report from [#74](https://github.com/junhoyeo/ranvier/pull/74) did not read storage. For its same signed fixture, the v2 SP1 run returned 672 bytes in 15,488,994 clocks. Its 278-byte read suffix matched the [pinned Aptos native `StorageAdapter` reads](fixture/payment-loader/native-payment-reads.bcs) exactly: 88 vault bytes, `vault_bytes_loaded=88`, 178 capability bytes, and `None` at nonce 1. Removing the nonce witness produced `STORAGE_ERROR` (`missing state read witness`); changing a sibling produced a root mismatch. Neither negative produced public bytes.

`Witnesses` is BCS `(resources, tables)`. Both are canonical `BTreeMap`s: `(address, StructTag) → StateReadWitness` and `(handle address, encoded key bytes) → StateReadWitness`. The map key is only a lookup index. The actual trait arguments determine the key that must authenticate. Use the [typed native read exporter](../authenticated-module-read/STATE_READS.md) for each record. A real VM can use `VerifiedCatalog::insert` for further module witnesses and `modules()` to give its loader exactly those authenticated code bytes.

Resource reads require a key struct with the right arity and the exact defining module metadata from the authenticated code catalog. Unannotated resources use their ordinary state key. For a grouped member the supported `resource_group_member` attribute supplies the container `StructTag`: the directory entry at `(owner, container_tag)` must authenticate a **ResourceGroup**, not a Resource. The reader opens the entire persisted group, validates the canonical BCS `BTreeMap<StructTag, Vec<u8>>` and only then looks up the requested member. An absent group **proof** establishes every member is absent. A missing witness, unsupported attribute, or any delayed-field `Some(layout)` yields a storage error, not `None`.

For grouped reads, put the `0x1::gas_schedule::GasScheduleV2` resource witness at `(0x1, gas_schedule_tag)` in the same directory. The resolver authenticates the feature version at the same root (43 in the fixture). It currently supports version ≥9 and nonempty stored groups or proven absent groups. In that range the full-StateView `StorageAdapter` charges the canonical group blob size on the first access to `(owner, container_tag)`, even on a member miss, and the returned member’s byte length on every access. For a nonempty canonical full map this blob length also equals the upstream sum of serialized tags/values and the ULEB128 count. Pre-9 behavior and a physically stored empty group are not guessed. The cache is local to one resolver: use a fresh resolver per VM session. This accounts for bytes loaded, not transaction gas, fees, delayed-field exchange or grouped writes.

**Native differential.** Using pinned `InMemoryStateStore::as_move_resolver` on the after-A parent, the [six native results](fixture/group-loader/native-members.bcs) contain complete optional member bytes and `u64` load sizes. A test calls the real Move trait in the same order and compares all bytes:

| Requested address and member | First read in a fresh resolver | Later read in the same group |
| --- | ---: | ---: |
| `0xa` / `0x1::object::ObjectCore` (89 bytes) | 744 | 89 |
| Signed sender’s primary APT store / `0x1::fungible_asset::FungibleStore` (41 bytes) | 341 | 41 |
| Same funded group / `0x1::fungible_asset::Metadata` (absent) | 300 | 0 |

The sender’s primary store address comes from the pinned APT store derivation used by the [fee coverage qualification](../signed-account-precheck/APT_FEE.md). Supplying a genuine ordinary-key non-inclusion proof for `0xa`’s `ObjectCore` cannot hide its real grouped value. Supplying no gas witness or a delayed-field layout is also rejected. No writes or `TransactionOutput` were materialized in these comparisons.

For the coin conversion path’s V1 supply, delayed V2 supply and recipient FA store, see [APT supply and recipient reads](PAYMENT-SUPPLY.md).

## Reproduce with public fixtures

From `proofs/move-core-session`, use fresh output paths. `$HOST` is the [SP1 6.10.0 execute host](https://github.com/junhoyeo/ranvier/tree/8d56523/proofs/execute-host). `$ELF` is the guest built with the [pinned compiler and flags](README.md#reproduce).

```sh
cargo +1.97.1 test --locked
cargo +1.97.1 build --release --locked --target riscv64im-succinct-zkvm-elf --bin signed-payment-link
D=$(mktemp -d)
F=fixture/payment-loader
A=../authenticated-module-read/fixture
S=../signed-account-precheck/fixtures
ROOT=$F/parent-root.bin
SIGNED=$S/agent_pay.signed.bcs
ACCOUNT=$A/account-read.bcs
(printf '\002'; cat "$F/aptos-coin-read.bcs" "$A/payment-vault-read.bcs") > "$D/modules"
cargo +1.97.1 run --locked --bin signed-payment-link -- "$ROOT" "$SIGNED" "$ACCOUNT" "$D/modules" "$F/after-a-state-reads.bcs" "$D/native"
"$HOST" "$ELF" "$D/guest" "$ROOT" "$SIGNED" "$ACCOUNT" "$D/modules" "$F/after-a-state-reads.bcs"
cmp "$D/guest" "$D/native"

(printf '\002'; cat "$A/payment-vault-read.bcs" "$F/aptos-coin-read.bcs") > "$D/swapped"
# Byte 441 is the low byte of the signed fixture's u64 amount, not the signature.
python3 -c 'import sys; from pathlib import Path; b=bytearray(Path(sys.argv[1]).read_bytes()); assert b[441]==17; b[441]=16; Path(sys.argv[2]).write_bytes(b)' "$SIGNED" "$D/changed"
# Expect each command below to return nonzero and to leave the new output path absent.
"$HOST" "$ELF" "$D/bad-account" "$ROOT" "$SIGNED" "$S/owner.witness.bcs" "$D/modules" "$F/after-a-state-reads.bcs"
"$HOST" "$ELF" "$D/bad-module" "$ROOT" "$SIGNED" "$ACCOUNT" "$D/swapped" "$F/after-a-state-reads.bcs"
"$HOST" "$ELF" "$D/bad-amount" "$ROOT" "$D/changed" "$ACCOUNT" "$D/modules" "$F/after-a-state-reads.bcs"
```

This is a loader diagnostic, not an Aptos transaction executor. It does not run the prologue, create a VM signer, check expiration or policy, execute a native or Move payment body, deduct fees, or produce a state change. No proof or settlement key was generated.
