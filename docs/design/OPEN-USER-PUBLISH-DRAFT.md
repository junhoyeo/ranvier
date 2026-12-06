<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Open user publication: diagnostic implementation plan

This branch is not a production execution path and does not authorize a proof,
deployment, or change to the existing payment guests. It is stacked on #224
and tracks #225.

A new internal laboratory seam executes checked signed user transactions
sequentially against an opaque, root-pinned authenticated witness. It admits a
module write only after the same transaction passes the #224 publish
verification and output-bijection gate. All module writes to `0x0` through
`0xf` or `0xa11ce` are forbidden. Every output is checked against #223 policy,
and exact features, gas, clock and deposit-cursor writes are rejected. Existing
payment and diagnostic wrappers continue to reject all module writes. The lab
seam does not implement a complete issuance, supply or settlement policy and is
not a public admission interface.

Parent modules may be assumed verified only under an independently established
audited genesis, pinned verifier identity and accepted predecessor chain.
Fixture experiments explicitly assume these facts; a sparse root does not prove
them. Unknown or mismatched module provenance must reject instead of silently
falling back to verification. Newly staged modules always receive full
verification, including byte-identical republishes. No per-module certificate
state or synthetic certificate write is proposed.

The current integration seam is compiled only for crate unit tests and the
RV64 guest. This preserves the legacy root workspace and node dependency graph.
A production native adapter must separately integrate and test the paired VM,
VM-types, and block-executor overlays at the root workspace; the test-only
native driver does not establish that integration.

Remaining work includes strict VM/cache scope and lock behavior, full output
policy integration, a calibrated proving-work policy, bounded witness decoding,
immutable spec and guest-key binding, audit and native/RV64 output-root parity.
Tests and proofs are required before any production claim.
