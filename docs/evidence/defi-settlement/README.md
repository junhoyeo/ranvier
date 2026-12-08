<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Historical DeFi settlement guest observations

These reports and retained outputs come from research PR #208 at
`0744994e2f497355e025cada66550e3a580bfd48`. The original scratch harness is
not imported. Results describe the listed local builds, inputs, and workloads,
not current `main`, verification of a settlement proof, or approval to deploy.

- [Scratch execution measurements](measurements.md)
- [Sampled CLMM profile](clmm-sampled-profile.md) and [hash callers](clmm-hash-callers.md)
- [Verify-once diagnostic at `40b48b3`](verify-once-40b48b3/README.md)
- [Verify-once diagnostic at `6c8d137`](verify-once-6c8d137/README.md)
- [Proposed guest generalization](../../design/SETTLEMENT-GUEST-GENERALIZATION.md)
- [Proposed external audit scope](../../audit/DEFI-AUDIT-SCOPE.md)

The two `SHA256SUMS` files verify the archived bytes. They do not replace a
reproducible build or authenticate the source-to-ELF relationship.
