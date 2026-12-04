# Local non-redeemable zero-genesis boot experiment

This is an inert, isolated VM boot, not a funded or immutable chain. It has no validator set, no deposit issuer, no fee/refund reserve, and no qualified epoch or transaction processing. Do not deploy or treat balances as redeemable. Its candidate namespace remains rejected by the runtime admission checks.

Build with the pinned aptos-core checkout and existing Rust 1.90.0 compiler cache:

```sh
python3 tools/materialize_zero_taocoin_framework.py --upstream /path/to/aptos-core --out /path/to/new-source-dir
cd crates/ranvier-aptos-executor
cargo +1.90.0 run --locked --example ranvier_framework_build -- /path/to/new-source-dir
cargo +1.90.0 run --locked --example zero_tao_boot -- /path/to/new-source-dir/ranvier-test.mrb /path/to/new-output-dir
```

The boot checks the actual bundled bytecode hash and resulting state root and calls the published `coin::supply<TaoCoin>`, `coin::coin_supply<TaoCoin>`, and `fungible_asset::supply<Metadata>(0xa)` views; each must return `Some(0)`. It rejects retained known faucet, staking reward and transaction-fee refund mint-cap resources. It uses non-test genesis, no validators, and no test fixture account allocations. The host API requires a public-key argument even though the non-test path does not use it.

Pinned boot: chain ID 80; bundle SHA3-256 `602e04831dfc1ffad8f06a95815672bc6156109b6b0b2f5c3a9395554d24b633`; framework digest `6620f16cd80e00d7eee0d2b2141aea54ddf20dbde389eb4feb0cfb9711265d72`; state root `9858a14fa10e89806b01bf5bf4e93a6b3e2d998a4f3e97b7fc1ee3251c6266a4`. These are experimental artifact identities, not an admitted ledger domain or fee-policy ID.

Authority inventory: `tao_coin::initialize` creates a temporary `MintCapStore` and returns a copy; the overlay destroys the returned copy and genesis completion destroys the store. No `stake::AptosCoinCapabilities`, `transaction_fee::AptosCoinMintCapability`, `tao_coin::MintCapStore`, or `tao_coin::Delegations` resource survived the boot scan. Generic `coin::mint` needs a `MintCapability`; `coin::get_paired_mint_ref` borrows the `0xa` FA mint ref only with that capability and a hot-potato receipt. `fungible_asset::mint` needs that ref. The generic paired ref remains in framework state; the scan alone is not a proof that upgrades cannot expose it. `transaction_fee::mint_and_refund` and `stake` reward/fee distribution still contain mint code and lack the capabilities they expect. `tao_coin::mint` / delegation / claim likewise still exist. The experimental `veiled_mint_from_coin` converts supplied coins; the broader generic conversion and authority audit remains open.

The test chain-79 executor reclassifies the **final** post-state and compares its fixed framework execution spec; a native test confirms a removed reserved module is rejected. That is canonical acceptance protection for the test profile, not removal of Move governance privileges. It does not prove rejection of change-use-restore within a batch or capability resurrection. The chain-80 inert boot is not admitted as that test profile and has no qualified funded transition.

The genesis retains the burn capability in `transaction_fee`, but neither the staking mint cap nor the storage-refund mint cap is installed. Thus the upstream reward, fee-distribution and excess-refund paths are not qualified; removing their capabilities is not a supply-neutral replacement. The temporary framework mint store is destroyed during genesis. No deposit or withdrawal capability is installed. Framework governance retains reserved-address signer capabilities (`genesis::initialize` / `aptos_governance::GovernanceResponsbility`); proposal resolution and `code::publish_package` require further audit, so this build is not claimed immutable. The ordinary generic coin/FA mint APIs and capability creation/ownership, module upgrades, and signer/authenticator privilege rules must be resolved before any funded profile.
