<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Draft per-environment verifier configuration

This overlay derives from Aptos revision `e33e3c1b9e8c4780b488df66fed58ee990de8b16`,
using the resolved manifest from the #273 research overlay. Upstream Apache-2.0
copyright and license notices are preserved. Unlike that overlay, default
constructors retain the upstream limit. The explicit constructor injects a limit
before constructing the runtime; the block cache manager compares the entire
effective verifier BCS with the bytes from an independently pinned draft spec.
The explicit path is native-only so far. Guest integration and finalization are
not implemented or qualified. The constructor does not authenticate its inputs.

`proofs/chain184-settlement-draft/overlays/aptos-block-executor-v3-draft.patch`
is an inert candidate patch for the generated guest block-executor after the
existing verify-once overlay. Its input file matches that overlay's recorded
Git blob. It is not applied by the preparer and does not change legacy guest
artifacts. A future v3 preparer must apply it with checked input and output tree
hashes and select this environment overlay in the guest's Cargo patch table.
It must also provide a guest-owned trusted spec pin, not a pin supplied in the
witness or by the host, before using the new manager constructor. No guest
observer or guest execution has been implemented or verified here.
