# Chain 184 v3 secondary-holder candidate: static inventory draft

This diagnostic covers the local `144082c3` secondary-holder candidate, not a
production qualification, accepted head, proof, or signer-unreachability claim.
The `--v3-secondary` profile separately pins parent BCS SHA3-256
`15e5b2719e5d0f0e10baff0e864b189af0f7d59138ed2dab53a71bb23bb1801c`,
state root `e3e63359eb0bafe2171f1dd77408d83915c538daaca1370f2b99f6d579af6dae`,
chain 184 and version zero. The candidate bundle was separately identified as
SHA3-256 `5b38f9fbf9e0f9ef58d33b19f1d1d41f9dd1b76e60f611c2f99be1d79a3a1131`;
this inventory does not load or verify that bundle, nor prove parent ancestry.
Prior historical, test-setup, and `--v3` identities remain separate. The
inventory `--v3-feature-off` selector was run against #222 candidate `800842e`
for the feature comparison below. The separate production module-audit
selector for that candidate was not run.

A local run counted 162 module keys and statically decoded 94 typed payloads,
including five table rows and nested standard Any payloads; it identified eight
table handles, with no unclaimed rows or opaque closure/raw structs reported.
The program did not verify module bytecode. Its v3-scoped checks found an empty
global derivable-AA registry root with no node-storage table, zero
`0xa11ce` authentication key, empty publisher signer/rotation offers, and one
publisher package `RanvierExitRecipient` with policy byte 2 (immutable in the
pinned upstream source). Those checks are not proofs that all auth, publishing,
upgrade or native paths are unavailable.

The traversal reported one direct `coin::MintCapability<TaoCoin>` in
`0x1::tao_deposit::Mint` and one `fungible_asset::MintRef` in the `0xa` paired
asset object. It also reported `0x1::transaction_fee::StorageEscrow` at `0x1`,
containing a `fungible_asset::TransferRef` and a holder typed as
`object::Object<fungible_asset::FungibleStore>`. A later attributed scan decoded `holder.inner` as
`0xc81398fedc7dfec9b3f95d08e1a2dbbb75e63c72c14d3e490ae9944b00e8ee6d`
and `transfer_ref.metadata.inner` as `0xa`; `reserved` and `earned` were zero.
These are stored values, not an analysis of who can access or invoke the ref.
The counts do not prove exclusive or non-extractable authority.
No direct `account::SignerCapability` instance was printed. Absence of a
visible resource or capability does not establish that a signer cannot be
created or a capability cannot appear in a later state. Arbitrary opaque
application byte serialization, permissioned and delegated signers, VM/viewer
parity, bytecode reachability and native/upgrade paths remain unreviewed.

## Static environment comparison

The same local executable measured the following values for this candidate and
the historical root `6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26`:

| Measured value | Secondary | Historical |
| --- | --- | --- |
| Gas feature version | 43 | 43 |
| Verifier config BCS SHA3-256 | `be9ee75361e2e3e9a5b1317995a5d087d1eb7ff6904240b2e8fb79cc61e98ace` | same |
| VM config BCS SHA3-256 | `4c18490ef89611732cec43a32d4d5319ccb0da17398d090b070fc650395ba669` | same |
| On-chain Features value SHA3-256 | `7f0aebd6c00f921c8e88462c0f5394e92ed7dcd849f87049fa01cf09426404f0` | `20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316` |

Equal configuration digests do not identify the verifier binary, native
registry or production behavior. A subsequent scan decoded the enabled bitsets.
Relative to the historical parent, the secondary has bits 50 and 67 disabled
where the historical parent has them enabled; no other bit differs. Bits 28,
65 and 91 are enabled in both, and 36 and 68 are disabled in both. The #222
`800842e` feature-off parent has the same enabled bitset as secondary. These
are state observations, not a security or runtime-equivalence conclusion.

## Reproduce

From `crates/ranvier-aptos-executor`, with the exact candidate parent:

```sh
CARGO_TARGET_DIR=~/ranvier-worktrees/shared-executor-target-2 CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 nice -n 10 cargo +1.90.0 run --locked --offline --example chain184_authority_inventory -- --v3-secondary /Users/junhoyeo/ranvier-worktrees/v3-secondary-evidence-144082c3/parent-a.bcs
CARGO_TARGET_DIR=~/ranvier-worktrees/shared-executor-target-2 CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 nice -n 10 cargo +1.90.0 test --locked --offline --example chain184_authority_inventory
```

The local scan exited 0, and four synthetic tests passed. Retained outputs are
`/tmp/chain184-secondary-ref-bits.txt`,
`/tmp/chain184-historical-ref-bits.txt`, and
`/tmp/chain184-222-ref-bits.txt`. Selected attributed lines are recorded in
[`chain184-secondary-feature-ref-observations.txt`](chain184-secondary-feature-ref-observations.txt).
The static observations were independently reviewed; production verifier/native
evidence is still required; no proof or circuit
cache was written for this diagnostic.
