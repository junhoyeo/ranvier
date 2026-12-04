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

## Isolated Move unit tests

The fixture mints test-only balances with no L1 spend rights. Prepare it from
the pinned Aptos Git commit into a new path, then run the upstream test runner
with the pinned native toolchain and an existing warm Cargo target:

```sh
python3 tools/prepare_tao_withdraw_tests.py --upstream /path/to/aptos-core \
  --out /path/to/new-private-fixture
cd crates/ranvier-aptos-executor
CARGO_TARGET_DIR=/path/to/warm-target cargo +1.90.0 run --locked --offline \
  --example tao_withdraw_compile -- /path/to/new-private-fixture/tao-withdraw-package
```

These Move unit tests execute without signed transactions or gas charges. They
check paired-FA and Coin supply separately as well as total supply and sender
balance. They do not establish sponsored transaction behavior, gas exclusion,
proof binding, or L1 backing. The generated test sources are isolated from the
historical profile and are never deployed.

The key-free signed transaction replay is documented in
`fixtures/tao-withdraw-linear/README.md`. It uses a captured private local
post-payment snapshot and is not a guest proof or a payout authorization.

## Derivative

`../tao-withdraw-prototype-v2` is the derivative of this module. It adds the
pre-burn rejection of the all-zero AccountId32 beneficiary that the frozen L1
leaf admission treats as "missing beneficiary", closing the policy mismatch
between this entry and the L1 obligation codec. This v1 source and its
recorded runs stay unchanged; any genesis adopting v2 is a separate framework
overlay with its own bundle and root.
