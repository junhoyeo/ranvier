# Withdrawal prototype — isolated, unbacked, not deployable

This source is **not installed or endowed in any candidate genesis**. It is a
prototype for a new zero-supply profile, not an upgrade to the historical test
profile. Its test-only minting cannot establish L1 backing or spend rights.
No redeemable balance, accepted proof, or withdrawal is asserted here.

A qualified genesis must install the burn capability once. The signer is the
actual transaction sender even in a sponsored transaction. The module withdraws
through `coin::withdraw<TaoCoin>`, which converts the paired FA as needed, then
burns the resulting coin. The event records the exact fields used by the guest:
SHA-256 of ASCII `ranvier/tao-withdrawal/request/v1`, a NUL, sender 32 raw
bytes, nonce u64 big-endian, raw rao u64 big-endian and native AccountId32 32
raw bytes. The guest must derive the instance-separated intent and the #123
leaf from the verified event and must bind actual full supply destruction.
See `request-v1.json`. The beneficiary is supplied by the signing user, not the
sponsor or proof submitter.

This module alone does not authenticate deposits or eliminate refund/reward
mints. Do not deploy it until the zero-supply genesis, exclusive authenticated
mint path, fee policy, full guest proof and L1 redemption are integrated and
independently tested. Unit tests do not establish sponsored transaction behavior.

## Compiler-only check

Create an isolated temporary package containing `sources/tao_withdraw.move` and
a `Move.toml` whose `RanvierFramework` dependency points to a materialized
TaoCoin framework directory. Then run the pinned compiler in-process:

```sh
cd crates/ranvier-aptos-executor
CARGO_TARGET_DIR=/path/to/warm-target cargo +1.90.0 run --locked --offline \
  --example tao_withdraw_compile -- /path/to/temporary-package
```

This checks test code but does **not execute tests**. The prototype includes
test source for burn, zero amount, beneficiary length, and repeated nonce. No
signed-user/sponsor VM execution or Coin-plus-FA supply readback is yet done.
A private seeded fixture must have no L1 spend rights.
