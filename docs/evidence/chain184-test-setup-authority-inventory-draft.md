# Chain 184 prepared test setup: authority inventory draft

This is an unbacked local test setup, not the v3 candidate, a production
qualification, or a signer-unreachability proof. The `--test-setup` profile
pins version-zero chain 184 parent SHA3-256
`0a471cf349af5907d95a600769ec7a1ab6b4c03dae5bc50fadedced353bf5647`
and state root `ae5c3b85624286b0b7718cb9a92311f3089f451ea1d4df94f9a7b0bd6b0447e7`.
The separate [v3 report](chain184-v3-68c1c76-authority-inventory-draft.md)
describes different input bytes and assertions.

The pinned static annotator counted 164 module keys and decoded 109 typed
payloads, including table keys and values and standard Any contents. It
identified 10 table handles and seven rows, with no unclaimed rows or opaque
closures/raw structs reported. Module keys were counted, not bytecode-audited.

- The global derivable AA registry root contains four decoded entries:
  `0x1::ethereum_derivable_account::authenticate`,
  `0x1::solana_derivable_account::authenticate`,
  `0x1::sui_derivable_account::authenticate`, and
  `0x7::test_derivable_account_abstraction_ed25519_hex::authenticate`.
  This is not the empty v3 registry.
- One direct annotated `coin::MintCapability<TaoCoin>` is in
  `0x1::tao_deposit::Mint`; one `coin::BurnCapability<TaoCoin>` is in
  `0x1::tao_withdraw::Authority`. The object at `0xa` has a paired FA MintRef
  and its `PairedCoinType` identifies `0x1::tao_coin::TaoCoin`.
- A second paired FA MintRef is at object
  `0xc91c5d4e02974d0926718d27587abca25253026a208d8a08671b14db3dd50100`;
  its `MintRef.metadata.inner` equals that same object address, not `0xa`;
  its `PairedCoinType` identifies
  `0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554::fixture_alpha::Alpha`,
  not TaoCoin. This is a separate fixture asset.
- The fixture publisher at
  `0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554`
  has a nonzero authentication key equal to that address and one package,
  `RanvierBatchFixture`, containing `payment_vault` and `fixture_alpha`.
  Its policy byte is 1; the pinned upstream source calls 1 compatible, not
  immutable. Local signed-fixture examples load private fixture keys and warn
  against external use. The local setup transaction vector (SHA3-256
  `3f69e183403e3f83dac57fe4f6236226a6ba49bc146b75e98c974cb06d4255e3`)
  contains five valid signed fee-payer transactions; four have that publisher
  as sender. The publisher sender public key derives the same authentication key/address via
  SHA3-256(public key || `0x00`). This is evidence of a fixture key binding
  at signing time, not current key possession or authenticated ancestry of
  the prepared parent. Treat signing and upgrade authority as potentially
  usable, not absent.
- The distinct fee-holding account at
  `0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d`
  has a zero authentication key and a populated signer offer to itself. Its
  reachability remains unverified; it is not the fixture publisher.
- No direct annotated `account::SignerCapability` instance was printed; this
  does not rule out signer offers, permissioned or abstracted signers, native
  signer creation, arbitrary serialized bytes, or later changes. `0xa11ce`
  was not the fixture publisher in this input. Absence of its account resource
  is not proof that it cannot authenticate or be created.

The static viewer is not proven equivalent to the production VM. Reachability,
underlying function code and native behavior, upgrade controls, signer/key
ownership and all other authority paths remain unreviewed. These observations
must not authorize funds or deployment.

From `crates/ranvier-aptos-executor`, reproduce using the exact local file:

```sh
CARGO_TARGET_DIR=~/ranvier-worktrees/shared-executor-target-2 CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 nice -n 10 cargo +1.90.0 run --locked --offline --example chain184_authority_inventory -- --test-setup /Users/junhoyeo/ranvier-worktrees/ranvier-priced-setup-ac4e6e6/prepared-genesis-6f3ec52.bcs
```

The local attributed output is `/tmp/chain184-test-setup-attributed-v2.txt`.
The separate key-binding diagnostic uses the same build settings:

```sh
CARGO_TARGET_DIR=~/ranvier-worktrees/shared-executor-target-2 CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 nice -n 10 cargo +1.90.0 run --locked --offline --example chain184_setup_key_binding -- /Users/junhoyeo/ranvier-worktrees/ranvier-priced-setup-ac4e6e6/setup-transactions.bcs
```

It pins the vector hash and verifies its signatures and sender-key bindings;
its local output is `/tmp/chain184-test-setup-key-binding.txt`.
The inventory profile asserts input identity and general structural decoding, not the
individual asset, AA, or package observations above; those are report readings,
not v3-style policy assertions. Passing this input to `--v3` was rejected by the byte pin. The inventory is a
diagnostic, not an admission gate; independent review is required.
