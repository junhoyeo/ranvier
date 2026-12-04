# Combined local TaoCoin experiment

**Local non-redeemable experiment.** No public deployment, accepted proof, finality, payout, or funded activation is implied. This profile is not accepted by the existing test-profile admission gate. Its positive deposit evidence comes from a retained network-isolated local chain, not from an authenticated production L1.

This patch layers on the pinned local-test materialization and incorporates the experimental private non-entry `0x1::tao_deposit`, `0x1::tao_withdraw` with a genesis-installed burn cap, fee holding transfers, genesis-time holding FA store creation, and reserved-account signer-cap removal / publication guards. It binds the private instance `888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb`. This instance identifies the retained private setup only. The fee path rejects storage refunds; no per-slot escrow, earned-fee allocation, or funded fee policy has been qualified. The Move guard and absent reserved governance capabilities do not prove all signer, native publication, or mid-batch state mutation paths immutable. No arbitrary signed operator should reach the private issuer; its trusted host dispatch and independent L1 prefix verification remain mandatory.

Build with Rust 1.90.0 and the pinned Aptos checkout; reuse the project target cache. Use fresh output paths:

```sh
python3 tools/materialize_combined_taocoin_experiment.py --upstream /path/to/aptos-core --out /path/to/new-source
cd crates/ranvier-aptos-executor
cargo +1.90.0 run --locked --example ranvier_framework_build -- /path/to/new-source
cargo +1.90.0 run --locked --example combined_genesis_boot -- /path/to/new-source/ranvier-test.mrb /path/to/new-genesis
```

Experimental identity: chain ID 83, bundle SHA3 `6d3af271ca05f3b04ac7d0ce924d5e55b85fbc8d10e3db8abce377c75ebf8384`, framework digest `1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf`, genesis state root `16e2eb2733faf566a735bb0bb3be14b15cb749a24e9877008bde1919d44b9da2`, encoded parent SHA3 `5491cafe1ce26a742eb792078963523163336d12c8ed4db7f7bc2f74b3059eee`. No qualified execution-spec/domain/fee ID is claimed.

The boot invokes all three real Move supply views and requires Some(0); checks deposit cursor and installed mint capability, withdrawal burn authority, absence of known unbacked staking/refund faucet caps, and the zero-auth-key holding account. It requires a holding primary store to exist at metadata 0xa, with zero balance. The source patch was independently re-applied to a clean materialization and all changed files compared byte-for-byte. A successful local boot alone does not test the signed fee, payment, burn, or rollback paths.
