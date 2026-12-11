<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Draft per-environment verifier configuration

This overlay derives from Aptos revision `e33e3c1b9e8c4780b488df66fed58ee990de8b16`,
using the resolved manifest from the #273 research overlay. Upstream Apache-2.0
copyright and license notices are preserved. Unlike that overlay, default
constructors retain the upstream verifier configuration. The explicit constructor
injects a full spec-derived config before constructing the runtime; the block
cache manager compares the effective config and its canonical bytes.
The general-v3 guest now selects the same environment overlay through its
reconstructed dependency graph. The constructor does not authenticate its inputs;
the execution profile and state must be checked by the caller.

`proofs/chain184-settlement-draft/overlays/aptos-block-executor-v3-draft.patch`
is the verifier-config patch for the generated guest block-executor after the
existing verify-once overlay. Its input file matches that overlay's recorded
Git blob. `proofs/general-move-v3/prepare_overlays.py` applies it with checked
input/output hashes. The legacy guest preparer remains separate.

`new_with_v3_escrow_config` additionally selects the v3 storage-escrow epilogue
and separates its cache identity with a domain-separated hash. Its environment
never enables delayed-field optimization. The corresponding block manager
rejects that feature in authenticated state and rejects lock contention instead
of falling back to a different profile. Ordinary constructors retain legacy
behavior. The patched VM must consume `uses_v3_storage_escrow()`; selecting the
environment alone is not evidence that an old VM implements the fee ABI.

The general guest must provide its own build-pinned execution profile, never a
profile selected by the witness or host. End-to-end proof and custody evidence
is recorded separately from these dependency/configuration checks.
