# Ethereum wallet experiment on the chain-184 TaoCoin recipe

**Local, non-redeemable, unaudited, incomplete.** This overlay puts the typed
action authenticator from [`ethereum-typed-actions`](../ethereum-typed-actions/README.md)
into the framework of the [combined TaoCoin experiment](../taocoin-combined-experiment/README.md)
so that it is published and registered at genesis. A native admission path
(`wire::chain184_wallet`) accepts wallet-signed TaoCoin transfers on this
profile, and the node's loopback HTTP roles and SQLite ledger serve it when
their anchor domain names it (see `crates/ranvier-node/NATIVE_HTTP.md`). No
settlement guest admits account abstraction. Nothing here authorizes funds.
Tracking issue: #191.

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

## Actions

- `supply(action)`: unchanged placeholder, no state change.
- `transfer(action)`: pays `amount` TaoCoin from the signer to `recipient`
  with `aptos_account::transfer`. The EIP-712 type is

  ```
  Transfer(bytes32 instanceId,uint64 destinationChainId,bytes32 account,address wallet,bytes32 recipient,bytes32 asset,string assetSymbol,uint8 assetDecimals,uint64 amount,string amountDisplay,uint64 maxGas,uint64 gasPrice,string maxFeeDisplay,uint64 expirationMs,bytes32 aptosDigest)
  ```

  under domain name `Ranvier Transfer` (Supply keeps `Ranvier Supply`), so a
  signature for one action type is never valid for the other. `asset` must be
  `0xa`; it is also the gas token, so one symbol and decimals pair covers both
  display strings. `authenticate` picks the message type from the entry
  function name.

  `transfer` is a public entry function, so any signer type can call it. It
  does not rely on the authenticator having run: it aborts unless the action
  names the signer as `account`, and it moves only that signer's balance. The
  instance, chain, display and deadline checks apply only to calls
  authenticated by `authenticate`.

`examples/typed-actions/transfer.ts` produces `golden-chain184-transfer.json`
with ethers (public test key 1, 0.25 TAO to `0xb0b`).

## Recorded identity

Built with Rust 1.97.1 from the pinned Aptos checkout:

| | |
|---|---|
| release bundle SHA3-256 | `5fbb3185b8863cf7ce69c4f4dbb0a227ba1ed1540c0435e07d97528b15b23c7d` |
| framework digest | `f58ce46b70fdf2c3eb043a7d051c8ee7900174ddafa8d46cc76cb3b031a6fa59` |
| genesis state root | `30b8a7132b0fe5a7fbf7c433db9fd67440eeec170ec5aa154d12f3d6f10600f1` |
| encoded parent SHA3-256 | `74ad27004067bb5c97fecdd4375355eb2a6be1a30c3ef9c6b3ab703a3490919a` |

The genesis is committed at
`crates/ranvier-aptos-executor/fixtures/chain184-ethereum-wallet/genesis.bcs`.
Two separate materializations gave identical bundle and genesis bytes.

## Reproduce

```sh
python3 tools/materialize_ethereum_wallet_experiment.py --upstream /path/to/aptos-core --out /path/to/new-source
cd crates/ranvier-aptos-executor
cargo +1.97.1 run --locked --example ranvier_framework_build -- /path/to/new-source
cargo +1.97.1 run --locked --example ethereum_wallet_genesis -- /path/to/new-source/ranvier-test.mrb /path/to/new-genesis
cargo +1.97.1 test --locked --test chain184_wallet -- --test-threads=1 --nocapture
```

Move unit tests need the upstream `tests` directories next to the sources
(test-only friend declarations), as in `tools/prepare_tao_withdraw_tests.py`:

```sh
aptos move test --package-dir /path/to/source-with-tests/aptos-move/framework/aptos-framework --skip-fetch-latest-git-deps --filter eip712_account
```

## What was run

- Aptos CLI 7.11.1 `move test --filter eip712_account`: 9 passed, 0 failed
  (Supply and Transfer golden digests and signatures, every-field binding for
  both types, high-S, wrong wallet, trailing bytes, display boundaries).
- `ranvier_framework_build` and `ethereum_wallet_genesis`: genesis succeeds
  with the patched `initialize`; the example's checks pass (features 36 off,
  85 and 88 on; module present; registry entry present;
  `tao_deposit::instance()` returns the pinned instance; `0xa` is TAO with 9
  decimals; no `aptos_coin` module).
- `tests/chain184_wallet.rs`, 9 tests passed. They cover:
  - `authenticate` running in the prologue of real transactions on this
    genesis: the ethers Supply vector is kept as success; a flipped signature
    byte and a flipped action byte are discarded.
  - An independent Rust EIP-712 implementation and secp256k1 signer
    reproducing the ethers Transfer vector byte for byte: derived account,
    action BCS, raw transaction, Aptos AA digest, EIP-712 digest, signature.
  - The end-to-end transfer and the negative cases listed in
    `docs/design/ETHEREUM-TYPED-ACTIONS.md`.
- Observed on this profile: the wallet account's first transaction (funded
  only by a system deposit, no account-creation transaction) is kept as
  success with a zero storage refund, so it does not hit the no-refund fee
  path, and authentication fits inside `max_aa_gas`. Whether an `Account`
  resource exists before that transaction was not asserted. The wallet transfer used
  1070 gas units (107000 rao at price 100); the sponsored Ed25519 transfer in
  the same batch cost 103400 rao.

## Revalidate after #291

The results above predate the merge from `main`. Before advancing the draft,
run these checks on the exact candidate commit with Rust 1.97.1 and loopback-only
networking. Use the checked-in wallet fixtures; do not regenerate them as part
of this check.

- Resolve the full graph with `cargo metadata --offline --locked --format-version 1`
  from the repository root, from `crates/ranvier-aptos-executor`, and from
  `tools/aa-context-probe`. Repeat from the root with
  `--features ranvier-node/aptos-backend`. The standalone executor uses its
  own lock and overlays; the workspace and probe do not inherit its test-only
  dependency edges.
- From `crates/ranvier-aptos-executor`, run
  `cargo test --offline --locked --no-fail-fast`. This covers wallet
  admission and the current executor guards. From the root, run
  `cargo test --offline --locked --workspace --no-fail-fast` and
  `cargo test --offline --locked -p ranvier-node --features aptos-backend --no-fail-fast`.
  The second command covers the wallet's SQLite and three-process loopback
  tests, including retrying a wallet receipt without creating witness storage.
  It also covers the ledger's separate witness storage tests. Recheck the
  legacy Ed25519 replay and HTTP acceptance with an
  approved local vault export, if available, as described in the
  [native HTTP guide](../../crates/ranvier-node/NATIVE_HTTP.md).
- From `tools/aa-context-probe`, use `cargo run --offline --locked --bin vector --`
  to check `../../examples/typed-actions/golden.json` at the default `0xcafe`,
  and `golden-chain184.json` and `golden-chain184-transfer.json` in the same
  directory at `0x1`. Verify that running each vector with the other address
  fails with `domain salt mismatch`.

These gates cover native admission only. This profile has no settlement guest
or proof and is not approved for deployment or funding.

## Not tested

- No real wallet (MetaMask or other) rendered or signed the Transfer type.
  Signatures come from ethers and from libsecp256k1 with a public test key.
- The node flow is tested on loopback with three local processes and one
  SQLite file. No restart between windows, no competing coordinators and no
  crash-recovery run was made on this profile; those are covered only for the
  Ed25519 vault fixtures.
- `ranvier-node execute --backend` and `benchmark --backend` have no value for
  this profile.
- The Aptos CLI compile is not compared with the release-bundle bytecode.
- No wallet-profile guest was built or executed. The only cycle count is for
  the two natives in a standalone guest (`proofs/wallet-auth-cost`); the Move
  VM part of a wallet transaction is not measured.
- CI does not build this profile or run `tests/chain184_wallet.rs` against a
  freshly built bundle; the test uses the committed genesis.
