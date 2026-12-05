# Superseded chain 184 v3 (`f2c30c9`): static authority inventory draft

This report records the superseded `f2c30c9` candidate. The `--v3` profile now pins a newer candidate, so the command below no longer reproduces this measurement without the earlier source revision.

This is a diagnostic of the candidate built from source `f2c30c9`, not a
production qualification or a proof of authority unreachability. That candidate
was superseded by #222 source `68c1c76`; these results must not be transferred
to the newer bundle or state. The `--v3`
profile separately pins parent BCS SHA3-256
`9f53737d1d81dd7171800effa9f117a1f3ccd6f9ff7efb1b1e47cca2cf2706e9`,
root `ab0969eaf6979a9ae1137c08a047dbb2bce35bb52875c31699660971b0f441f3`,
chain 184 and version zero. The historical candidate and its four AA
registrations are described in [the historical report](chain184-genesis-authority-inventory-draft.md).

A local locked/offline run counted 162 module keys and the pinned Aptos static
value annotator decoded 94 typed payloads, including five table rows and nested
standard Any values, with eight discovered table handles. No unclaimed rows,
conflicting table types, opaque closures or raw structs were reported. The v3
profile additionally checks that the derivable AA registry root is a leaf with
an empty entries vector and no node-storage table. This is a state-layout
observation of the approved empty registry, not a check of all authentication
routes.

The decoded `0xa11ce` Account has a 32-byte zero authentication key and
`None` for both signer and rotation capability offers. Separately, the fee
holding account at `0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d`
has a signer capability offer to itself; its reachability remains unaudited.
The publisher's PackageRegistry has one package, `RanvierExitRecipient`, with policy byte 2; the pinned upstream
`code.move::upgrade_policy_immutable` defines byte 2 as immutable. The example
requires exactly one publisher package named `RanvierExitRecipient`, with
policy 2. This is not a proof that every native or privileged publishing
path enforces that policy.

The static traversal printed one direct `coin::MintCapability<TaoCoin>` nested
in `tao_deposit::Mint` at `0x1`, one `fungible_asset::MintRef` in the `0xa`
paired-asset resource, and no direct `account::SignerCapability` instance.
It also finds other authority-related types; this is not a completeness or
unreachability proof. Arbitrary serialized bytes, static viewer/VM parity,
permissioned or delegated signers, account abstraction and native dispatch,
module bytecode reachability, package membership and every upgrade path remain
subject to independent review. Copyability and later state transitions mean a
genesis count alone cannot establish exclusive authority.

Reproduce from `crates/ranvier-aptos-executor`:

```sh
CARGO_TARGET_DIR=~/ranvier-worktrees/shared-executor-target-2 CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 nice -n 10 cargo +1.90.0 run --locked --offline --example chain184_authority_inventory -- --v3 /tmp/ranvier-chain184-v3-f2c30c9-genesis-a/parent.bcs
```

The local output is `/tmp/chain184-v3-inventory-final.txt`. The example is a
diagnostic only. Synthetic assertion tests do not exercise a mutated serialized
parent, nested-table queue handling, populated allocator storage, or changed
package name/count. It requires independently reviewed decoding and further
negative tests before its checks are used for a deployment decision.
