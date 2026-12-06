# Ethereum wallet experiment on the chain-184 TaoCoin recipe

**Local, non-redeemable, unaudited, incomplete.** This overlay puts the typed
action authenticator from [`ethereum-typed-actions`](../ethereum-typed-actions/README.md)
into the framework of the [combined TaoCoin experiment](../taocoin-combined-experiment/README.md)
so that it is published and registered at genesis. No settlement guest admits
account abstraction, no native ledger path admits it yet, and `supply` still
changes no state. Nothing here authorizes funds. Tracking issue: #191.

## What the overlay changes

`tools/materialize_ethereum_wallet_experiment.py` applies `combined.patch`, then
`ethereum-wallet.patch`, then copies `sources/eip712_account.move` into the
framework package.

- **Published at genesis.** The module is `0x1::eip712_account`, part of the
  framework release bundle. The combined recipe drops every reserved-account
  signer capability and guards publication at reserved addresses, so there is
  no later transaction that could publish or register it with framework
  authority. Its bytecode is covered by `profile::framework_digest`.
- **Registered by framework authority.** The genesis host calls
  `account_abstraction::initialize` once with the framework signer. The patch
  makes that call also add `0x1::eip712_account::authenticate` to the derivable
  registry. The host code is unchanged; the four upstream registrations
  (`0x7` test authenticator, Solana, Ethereum SIWE, Sui) still follow.
- **Instance read from settlement-pinned state.** The patch adds the view
  `0x1::tao_deposit::instance()`. The authenticator compares the signed
  `instanceId` with it instead of a publisher-initialized `Profile`. This is
  the `Consumed.instance` field that the chain-184 guests already pin
  (`wire/chain184_sparse_qualification.rs`, "wrong local instance") and whose
  resource `wire/chain184_batch.rs` refuses to let a batch write. `consume`
  never rewrites the field.
- **No initializer.** The EVM signing chain (1), pool, asset, symbol and
  decimals are module constants, so they are bytecode and cannot be set by a
  publisher. They remain local fixture policy, not a metadata registry.
- **Gas token.** Unchanged logic: `gasToken` must be `0xa` and symbol and
  decimals are read from that metadata object. In this framework `0xa` is the
  paired TaoCoin metadata (TAO, 9 decimals).

## Identity consequences

The authenticator identity is now `(0x1, eip712_account, authenticate)`. The
derived account address and the EIP-712 domain salt both include the module
address, so every address and signature differs from the `0xcafe` prototype.
`examples/typed-actions/test.ts --chain184` produces the vector for this
profile (`golden-chain184.json`): destination chain 184, gas `TAO`/9, fee
display `0.001 TAO`, account
`0x2ff45e7e3905ef804109e0a0f76a634ddc89a54012767525966fe897f567c8e5` for public
test key 1. Never fund that key.

The framework digest, release bundle, genesis root and execution-spec identity
all differ from the recorded chain-184 values (`1f6d96ba…`, `6d3af271…`,
`6b850dae…`). Existing chain-184 fixtures, guests and proofs do not apply to
this genesis and stay byte-for-byte reproducible from their own recipe.

## Chain-184 feature bits

Decoded from the existing strict-zero chain-184 genesis parent (SHA3-256
`927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923`), whose
features value is `0dbeffffffefdffedfefffffffff`: bit 36
(`AGGREGATOR_V2_DELAYED_FIELDS`) is clear; bits 59, 85
(`ACCOUNT_ABSTRACTION`) and 88 (`DERIVABLE_ACCOUNT_ABSTRACTION`) are set. That
parent's state contains the four upstream derivable registrations and no
`eip712_account`. `ethereum_wallet_genesis` uses the same feature override.

## What was run

With Aptos CLI 7.11.1, on a materialized copy with the upstream `tests`
directories added (the framework's test-only friend declarations need them, as
in `tools/prepare_tao_withdraw_tests.py`):

```sh
python3 tools/materialize_ethereum_wallet_experiment.py --upstream /path/to/aptos-core --out /path/to/new-source
aptos move compile --package-dir /path/to/new-source/aptos-move/framework/aptos-framework --skip-fetch-latest-git-deps
aptos move test --package-dir /path/to/new-source/aptos-move/framework/aptos-framework --skip-fetch-latest-git-deps --filter eip712_account
```

The patched framework compiled. Six unit tests passed: the chain-184 golden
digest and signature, every-field binding, high-S rejection, wrong-wallet
rejection, trailing action bytes, and display boundaries. `npm test` and
`node --experimental-strip-types test.ts --chain184` both passed.

## Not built, not tested

- `crates/ranvier-aptos-executor/examples/ethereum_wallet_genesis.rs` has
  **never been compiled or run**. The build host was below its free-disk limit.
  No release bundle was built with the pinned Rust compiler, no genesis was
  generated, and no bundle hash, framework digest or root is pinned.
- Therefore unverified in a VM: that genesis succeeds with the patched
  `initialize`, that the registry holds the entry, that `tao_deposit::instance`
  returns the expected bytes, and that an AA transaction authenticates on this
  profile. The unit tests do not call `authenticate`; they cover hashing,
  signature recovery and parsing only.
- The account-authentication gas limit (`max_aa_gas`, 60 gas units at the pin)
  has not been measured for this module on this profile. The extra
  `tao_deposit` read replaces the former `Profile` read.
- The fee path of the combined recipe rejects net storage refunds. Whether a
  first transaction from a derived account (lazy account creation) hits that
  path is unknown.
- The Aptos CLI compile is not the release-bundle build; bytecode equality
  between the two was not checked.
- No native admission, no state-changing action, no guest work.
