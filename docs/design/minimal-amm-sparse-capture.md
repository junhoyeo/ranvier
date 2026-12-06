<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Minimal CLMM sparse capture diagnostic

This is a local test-only diagnostic, not accepted-chain state, a proof, or
production admission. The setup parent version is fixed at 0. The independent
operator supplies its root and independently reviewed SHA3 pins for the setup,
funded, prerequisite and two-transaction oracle artifacts. The driver cold
replays signed funding and staging from that externally pinned full state,
compares every output and root, and reconstructs the candidate parent. This
checks local provenance; it does not authenticate the starting root as genesis.

The operator must separately construct and pin canonical BCS
`Vec<(ModuleId, [u8; 32])>` sorted strictly by module ID from the reviewed
compiled initial CLMM modules, and independently pin the raw package-metadata
SHA3s for the assets, staging and initial CLMM packages. The driver checks
signed funding and staging shapes, the complete staged chunks against that
inventory, all corresponding parent absences, and all actual initial module
creation writes. The fixture's feature-41-on setting is an exact external
config-byte pin, not a universal shared-gate policy; feature 36 is off and the
shared lab gate rejects delayed-field optimization.

Both full and sparse paths use the same sealed scoped Aptos VM and Aptos sparse
Merkle implementation. Read hints from cold execution are not absence proofs;
the full parent checks every requested absence. The sparse witness opens all
strictly observed reads and original-parent write keys. It is replayed on a
fresh attempt and closed only after the caller-owned tick observation. This is
not an independent VM or SMT comparison.

`minimal_observation_candidate` is an ignored test that emits only a
non-authoritative new-file observation candidate. The operator must separately
reconstruct/review and pin its exact BCS SHA3 from the cold oracle. Only the
separate ignored `minimal_amm_pinned_capture` test accepts that pin and creates
a new bundle directory with receipt last. A receipt is unkeyed local integrity
metadata, not authentication, finality, durability, proof eligibility, or a
replacement for externally pinned roots and replay. No production mode or
feature flag is changed.
