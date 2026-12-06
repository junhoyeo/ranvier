# Ranvier test TaoCoin execution identity

**In short.** This note asks how a native execution result is tied to one specific test chain configuration, so that a batch or receipt cannot be reinterpreted under another gas coin or framework. Three SHA3-256 digests (framework modules, fee policy, execution spec) are computed from the actual on-chain state, and the `RVRBAT01` batch tag carries the execution-spec ID. A batch whose tag does not match its parent's gas coin fails closed. The profile is a local test profile: its TaoCoin is not redeemable TAO. *Last checked against commit `63def1e` (2026-12-06).*

This profile is **local, test only, not redeemable TAO**. The gas type is `0x1::tao_coin::TaoCoin`, nine decimals, with paired metadata at `0xa`. Alpha is not gas. Do not reinterpret an AptosCoin receipt, `FeeStatement` byte string, or benchmark under this spec. Default/upstream test fixture bytes remain unchanged. The production engine and bytecode verifier are still the pinned Aptos/Move implementations; their dependency names, source notices and legacy wire/tooling identities are not new economic assets.

## What is committed

`profile::test_tao_spec` reads native state, not the client’s asset label: it checks chain 79, `CoinInfo<TaoCoin>`, the forward `CoinConversionMap` table entry and reverse `PairedCoinType` at `0xa`, FA decimals/symbol, and absence of the legacy gas module/info. For this test policy, normal fee charging burns the net test gas charge and an excess storage refund uses the test-only upstream refund path. Neither is a Subtensor transfer, protocol revenue claim or Alpha burn. Separate gas units from `gas_unit_price` in rao. The net sponsor charge is `gas_used * gas_unit_price - storage_refund_rao`; a negative result is a refund. Storage charges already included in `gas_used` must not be added twice.

All three digests below are lowercase hex of SHA3-256 over `ASCII(tag) || 0x00 || BCS(body)`:

- `ranvier/framework-modules/v1`: BCS ordered map from native `ModuleId` to the 32-byte SHA3-256 of its published bytecode for **all** reserved addresses `0x0..0xf`. An application published at another address does not change this digest. The byte-level release-bundle digest is separate: it includes package metadata not present in individual bytecodes.
- `ranvier/fee-policy/v1`: tuple `(test policy string, native GasScheduleV2 bytes, native Features bytes)`. These are the resource data, not debug strings. New funded fee distribution or refund mechanics must be separately specified and versioned.
- `ranvier/execution-spec/v1`: tuple `(version:u32, upstream revision string, chain_id:u8, full gas type string, decimals:u8, framework digest hex string, fee policy ID hex string)`.

The native batch tag `RVRBAT01` binds the execution-spec ID in the build field, followed by the chain, parent version, parent root and exact ordered signed transaction bytes. The legacy `RVABAT01` tag still binds its upstream revision instead. A legacy tag against a TaoCoin parent, and a Ranvier tag against an AptosCoin parent, fail closed. Ranvier results include their `execution_spec`; historical results do not acquire new fields. The ledger domain `ranvier/test-taocoin/v1/<execution_spec_id>` is paired with an independently trusted genesis root in the existing anchor. SQLite records the spec ID and the role signatures bind the domain/anchor. A coincident chain ID or an untrusted manifest supplied alongside an untrusted root is **not** proof of origin.

The qualified profile is checked in at execution spec `0379c8c3142fb974a4eceb7310059b6150fc6b7035353e318868d198e2e057ec` (framework module digest `b8bc21d865e6fd93e90323e03a7e2136cf91c7353393dcb6d37dce8072ce413d`, fee policy `aaffd2bd54e97f97427ca06e4ccb513c65b07105992738e815c4518e29e1346a`). Its [genesis manifest](../move-profiles/taocoin-local-test/genesis.json) pins the separately measured chain-79 genesis root and release bundle. Unrecognized framework bytecode, gas schedule or features are not accepted under the v1 profile; future changes must be explicitly qualified.

## Reproduction

Using a genesis and payment export from the corresponding Ranvier test framework build:

```sh
cd crates/ranvier-aptos-executor
cargo +1.90.0 run --locked --example test_tao_profile -- "$EXPORT/genesis.bcs"
RANVIER_TAO_FIXTURES="$EXPORT" cargo +1.90.0 test --locked --test test_tao_profile -- --ignored
```

There is no production or redeemable profile here. A funded instance needs exact L1 TAO deposit/proof/withdrawal reconciliation and restrictions on every mint/reward/refund path. Native Alpha positions and TAO collateral are not interchangeable.
