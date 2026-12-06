<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Minimal initial CLMM lab profile (source preparation only)

This separate profile records lab integrity locks from #252's local native
fixture; it does not authenticate a chain head or alter the 24-transaction guest.
The guest driver is source-only and unbuilt. There is no sparse capture,
native/guest parity, proof, accepted head, or production claim yet.
Feature 36 is off and feature 41 on in the upstream Aptos chain-4 lab parent.
The parent root/version and config bytes are local fixture assumptions, not a
Ranvier genesis or a consensus specification. All cap values describe this
fixture; they are not production limits.

The parent is after the separately recorded seven prerequisite transactions.
The two-transaction window starts with the final staged initial CLMM package
publish. The caller then invokes `tick_math` and creates `TickDiagnostic` with
BCS u128 value `2^64`. The local native oracle is recorded in
`/Users/junhoyeo/ranvier-worktrees/evidence-minimal-amm-4c84a7a-20261206a/`;
`pins/profile.json` and the two config byte files are copied from that oracle
and the independently pinned runtime builtin assets. Those artifacts do not
prove prior module verification. The published observation must verify proven
parent absence and the exact caller resource creation/value after transaction 1.

The source-only guest uses the shared minimal observer on the attempt-owned
witness after execution and before closure; no successful guest run is claimed.
Before a guest can be run, the shared observer and sparse witness need review,
independent capture and qualification. Both per-transaction roots, full output
bytes, observation bytes, signed inputs, config and profile identity must be
checked against independent evidence after final witness closure. The
prospective performance target is a hypothesis, not a measured result. Host
input caps, receipt and proof scheduling remain separate requirements.
