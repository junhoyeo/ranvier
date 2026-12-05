<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# SP1 resource metadata memo

This is a guest-only performance change, not proof qualification. The existing
Aptos `get_metadata` checks the immutable metadata list for V1 first, then V0,
BCS-decodes the selected bytes, and upgrades V0 by retaining its error map and
using default V1 fields. Its return value does not take a gas schedule, feature
configuration or execution state. It caches both successful and failed parses.

The Move loader still loads the module using its existing metering policy. A
new default resolver method accepts the already loaded `Arc<CompiledModule>`
and otherwise delegates to the original metadata-slice method. The SP1 Aptos
adapter uses a per-adapter 32-slot memo: an entry stores a `Weak` module owner
and the parsed result. A lookup reuses it only after the weak owner upgrades
and `Arc::ptr_eq` succeeds. Slot collisions, dropped owners and different
module allocations miss and invoke the unchanged content-keyed metadata LRU.
`Arc::make_mut` cannot change the observed module under a live weak reference
without disassociating that weak owner. No pointer, slot, or cache iteration
is exposed as an output; full module identity, not a truncated byte hash,
determines a hit. The original metadata path remains in use for writes and for
other resolver callers. The source shows no gas-feature input to decoding;
this does not imply all VM operations using metadata are independent of them.

## Overlay inventory

These two in-repo guest overlays replace two formerly machine-local patches
listed in #197. They start from the already prepared Aptos commit
`e33e3c1b9e8c4780b488df66fed58ee990de8b16` guest sources, including their
pre-existing zkVM-specific changes. They do not resolve the other local paths
or establish clean-checkout reproducibility for the whole guest.

| Overlay | Prepared source before this change | Source SHA-256 | Local changes |
| --- | --- | --- | --- |
| `patches/aptos-vm-guest` | `single-start-fresh/aptos-vm/src/data_cache.rs` | `3fcc26f75f938a93f03f04a809d6d4fbde10460ca69a50d8550cc14d0ea7c10a` | Add a guest-only per-adapter owner memo and route the module-aware resolver through the existing group-read logic. |
| `patches/move-vm-types-guest` | `no-namespace-hardened-vq9yuj_w/stage/move-vm-types/src/resolver.rs` | `cb27873ebce40246f4ca493537c551532245a73a80bac070d8c15ff2214ace36` | Add the guest-only default module-aware resolver method, falling back to the existing metadata slice. |

Their prepared `Cargo.toml` SHA-256 values before this change were respectively
`a44a9ea8763d5d287d24fc29cec41e036261c05d8ed43424d089e9c0e4c5e6af` and
`191a438006289947b2eb6cc11c0cbfddc2d5900c89e5f1c9f9351c9296b7465d`.
The in-tree runtime patch adds the matching module-aware call; native runtime
uses the old slice method. `crates/ranvier-module-metadata-cache` owns the
bounded memo and its native collision, owner mutation/drop, LRU eviction, V0,
V1 precedence and malformed V1 tests.

## Measurement limits

For the pinned two-payment capture the A/B run measured 38,799,993 → 38,596,533
global clocks and 45,655,685 → 45,444,218 PGU, with identical 873-byte public
output. These are executor measurements, not proving benchmarks. A same-scratch
batch control on N=100 with the A adaptation measured 543,796,391 → 531,808,647
cycles and 529,005,612 → 517,620,051 PGU; the complete 256-byte draft public
stream matched. That fixture contains one kept abort; its draft public format is
not the frozen payment public format. Batch results are local execution only,
not proof or production acceptance. Requalification is needed on final
integrated source and inputs.
