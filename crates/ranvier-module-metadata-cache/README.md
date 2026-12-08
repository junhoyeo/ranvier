# ranvier-module-metadata-cache

A bounded memo for Move module metadata. `ModuleMetadataCache::get` returns
the `RuntimeModuleMetadataV1` for an `Arc<CompiledModule>`, reusing a previous
result only when the cached entry's `Weak` owner upgrades to that exact `Arc`.
The table has 32 slots; a collision or a dropped owner is a miss, which falls
back to the pinned Aptos `get_metadata` lookup.

It exists for one consumer: a guest-only overlay of `aptos-vm` used by the
chain-184 SP1 guests, where it avoids re-deriving metadata for the same live
module. The overlay that adds the dependency is
`proofs/chain184-settlement-draft/reproducible-overlays/aptos-vm.patch`. The
source-purity argument, the tests and the measurement limits are in
[`proofs/chain184-settlement-draft/metadata-cache.md`](../../proofs/chain184-settlement-draft/metadata-cache.md).

No crate in the root workspace depends on this one. It appears in the
lockfiles of `proofs/chain184-settlement-draft` and
`proofs/chain184-batch-draft` through the patched `aptos-vm`.

## Build

The crate declares its own empty `[workspace]`, has its own `Cargo.lock`, and
depends on `aptos-types` and `move-binary-format` at the pinned `aptos-core`
revision `e33e3c1b9e8c4780b488df66fed58ee990de8b16`. Its unit tests are in
`src/lib.rs`. No build or test command for this crate alone is documented
elsewhere in the repository; the pinned Aptos dependencies make a first build
large.

Added in PR #188. Unaudited, like the rest of the guest overlay graph.
