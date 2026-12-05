# Chain 184 v3 (`68c1c76`) genesis: static authority inventory draft

This is a diagnostic of the candidate built from source `68c1c76`, not a
production qualification or a proof of authority unreachability. The `--v3`
profile separately pins parent BCS SHA3-256
`de4f2915aaaf62d2a2212745c5048afc50aa6816fd1caadce2cec81335c124de`,
root `11bdb3999021f0c2194d9ca8a0935bce46ce3f74295320589ce60dccff8dbac1`,
chain 184 and version zero. The historical candidate and its four AA
registrations are described in [the historical report](chain184-genesis-authority-inventory-draft.md).

The later #222 `790c40a` candidate's reported output parent and input bundle
were independently hashed and match the bytes used by these diagnostics:
parent SHA3 above and bundle SHA3
`60173a813bce5f687375cd27e041c1fc3fe40016bda18ea0a866c78dde336de1`.
These static observations apply to identical bytes under the hash assumptions.
They do not attest the later builder's provenance or its additional checks.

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
CARGO_TARGET_DIR=~/ranvier-worktrees/shared-executor-target-2 CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 nice -n 10 cargo +1.90.0 run --locked --offline --example chain184_authority_inventory -- --v3 /tmp/ranvier-chain184-v3-68c1c76-genesis-a/parent.bcs
```

The run summary and full-log SHA-256 are in
[`chain184-inventory-attributed-receipts.json`](chain184-inventory-attributed-receipts.json);
the full local log is `/tmp/chain184-v3-68c1c76-attributed.txt` and is not
committed. The example is a diagnostic only. Synthetic assertion tests do not exercise a mutated serialized
parent, nested-table queue handling, populated allocator storage, or changed
package name/count. It requires independently reviewed decoding and further
negative tests before its checks are used for a deployment decision.
