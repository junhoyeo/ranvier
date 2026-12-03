# Signed maximum-fee coverage on the primary APT store

`apt_fee::check_signed_apt_fee(root, signed_bcs, account_witness_bcs, &features, &group)` checks a single legacy Ed25519 script on the **plain primary APT fungible store path only**. The caller must independently trust the parent root. The Aptos transaction signature covers the sender and gas terms, not this root. All three state reads are checked against the same root. Missing or invalid proofs are errors, not zero balances.

At the [pinned Move revision](https://github.com/aptos-labs/aptos-core/tree/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/framework/aptos-framework/sources), `transaction_validation` selects `aptos_account::is_fungible_balance_at_least` when `0x1::features::Features` bit 65 is enabled. A missing resource or unset flag is unsupported here, not a reason to substitute a `CoinStore`. The signed sender's primary store address is `SHA3-256(sender[32] || 0xA[32] || 0xFC)` with `0xA` encoded as a 32-byte account address. The leaf is **Path::ResourceGroup**, not **Path::Resource**, for `0x1::object::ObjectGroup` at that derived address.

The entire authenticated group is decoded as the pinned canonical BCS map. Like `fungible_asset::is_address_balance_at_least`, missing `FungibleStore` means a balance of zero, and a nonzero store balance takes precedence. This check does not consult the `frozen` field. If the store balance is zero and `ConcurrentFungibleBalance` is present, Move calls the aggregator native. This implementation returns an unsupported error; it does not report zero or interpret a delayed field. Otherwise it requires balance ≥ the checked `u64` product of signed price and maximum gas units.

For a VM resolver, `VerifiedObjectGroup::read(root, address, &witness)` authenticates one ObjectGroup. `member(&requested_address, &member_tag)` returns the raw Move value or proven absence in that group; a different address errors. Dispatch to it **only for members of ObjectGroup** according to authenticated module metadata or the pinned members of this narrow path. This is not a default resolver for unrelated types. The separate signed fee API authenticates the transaction and derives the requested group internally; `primary_apt_store(address)` by itself grants no authority.

## Native and SP1 execution on the after-A parent

Root `cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a`, Aptos `e33e3c1`. Both measured stores contain `FungibleStore` and no `ConcurrentFungibleBalance`.

| Signed transaction | Fee / balance (octas) | Native Aptos batch result | RV64 fee check |
| --- | ---: | --- | --- |
| b-alt, agent | 50,000,000 / 999,956,600 | success | accepted |
| Owner, ordinary price | 50,000,000 / 999,382,800 | kept Move abort 201 (later in the script) | accepted |
| Owner, price 2,000, maximum 500,000 units | 1,000,000,000 / 999,382,800 | `discard:INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE`; unchanged root | rejected |

Swapped store proofs, a store proof used for `Features`, and the wrong stored authentication key each reject in SP1 with no public bytes. This is a read and comparison, **not execution of the prologue**, an account signer, fee charging, state transition or settlement proof.

### Reproduce

With the [native fixture and isolated SP1 tools](../../docs/evidence/sp1-guest-dependency.md), the `apt_fee_oracle` example takes `PARENT ROOT SIGNED_SCRIPT NEW_HIGH_FEE_CONTROL`. It uses pinned Aptos `Features`, `primary_apt_store`, `ObjectGroupResource`, and `FungibleStoreResource` for an independent typed projection. The underfunded control uses only Aptos's public simulation genesis key. Run native examples from `crates/ranvier-aptos-executor` with `cargo +1.90.0 run --locked --offline --example NAME -- ARGS`. Use a new file for each output. `state_read_witness PARENT ROOT resource 0x1 0x1::features::Features OUT` exports Features; `state_read_witness PARENT ROOT group STORE_ADDRESS 0x1::object::ObjectGroup OUT` exports the group using Aptos `StateKey::resource_group` and `SparseMerkleProof::verify`.

From `proofs/signed-account-precheck`, run native `cargo +1.97.1 test --locked --offline --lib`. With the pinned RV64 environment, build `--release --target riscv64im-succinct-zkvm-elf --bin check-signed-apt-fee`. The execution-only host arguments after the ELF are: new public output path, parent root (32 bytes), full signed script, account witness, Features witness, and ObjectGroup witness. The last two witnesses are BCS `StateReadWitness`. On success it publishes exactly `root || SHA3-256(signed_bcs) || primary_store_address || balance_le64 || maximum_fee_le64` (112 bytes). An insufficient or unsupported input exits nonzero instead.
