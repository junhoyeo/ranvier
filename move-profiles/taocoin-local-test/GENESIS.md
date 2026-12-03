# Local test TaoCoin genesis

After [building the release bundle](README.md), run from the repository root:

```sh
cd crates/ranvier-aptos-executor
cargo +1.90.0 run --locked --example tao_genesis --   /tmp/ranvier-taocoin-test/ranvier-test.mrb /tmp/ranvier-taocoin-genesis
```

The command requires a new output directory. It verifies the release bundle checksum **before** deserializing it. The unchanged upstream genesis VM executes that release on empty state, initializes one test validator and publishes its framework packages. No prebuilt AptosCoin genesis, manual account inserts, synthetic gas-store writes or post-genesis mint transaction are used. The upstream test-only host ABI name `genesis::initialize_core_resources_and_aptos_coin` is preserved; the initialized type really is `0x1::tao_coin::TaoCoin`.

`parent.bcs` is a complete `RVAPAR01` snapshot at local version zero. `genesis.json` records the Aptos sparse Merkle state root, byte-level SHA3-256 of that snapshot and of the release bundle, and module counts by address. The exporter checks these values against the checked-in [genesis manifest](genesis.json) before writing. The release bundle hash is a build checksum, not a ledger domain, an L1 block hash, or a hash over deployed modules alone.

Chain ID **79** is local and does not identify a public network. The only liquid allocation to a fixture participant is one test TAO (`1_000_000_000` raw test rao) to the sponsor. One validator starts with `100_000_000` raw test rao staked. `max_stake` is `1_000_000_000` raw and new validators are disabled. All test keys are public fixtures; never send funds to them. The package publisher at `0xa11ce` has an explicit rotated authentication key and zero native balance. Derived-address test accounts use upstream default-account authentication (Ed25519 authentication key equals address) until the account resource is materialized. `actors()` only reconstructs the four test signers; it does not create or fund accounts.

The builder checks the TAO symbol and nine decimals in typed `CoinInfo`, verifies that `0xa` is paired with TaoCoin, rejects the legacy AptosCoin module and info, and ensures no faucet `MintCapStore` or `Delegations` resource survives. This does **not** assert supply conservation under a future funded policy: the fee and staking modules retain the upstream test capabilities described in the [framework fee audit](README.md#fee-and-compatibility-audit). There is no represented Alpha at this genesis, and neither asset is a redemption claim. Old AptosCoin fixtures use their original genesis and helpers.
