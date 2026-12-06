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
