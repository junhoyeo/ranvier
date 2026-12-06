<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# V3 atomic settlement draft

Private development artifact only. **Do not deploy or fund.** The constructor
pins a supplied spec digest and config independently: it does not authenticate
that any of its queue, maturity, minimum deposit, verifier or other parameters
match the finalized ExecutionSpec. A codehash does not qualify a verifier or
prove it is a non-proxy. No real proof, native deposit, transfer, refund, exit
claim, direct JMT proof or custody behavior has been qualified for this v3.
The minimum deposit is an uncalibrated immutable constructor placeholder; do
not interpret tests as approval of any amount.

The isolated inbox adapts #205's native-value forwarding and deposit prefix
semantics to permissionless callers, preserving refund identity via 0x80c.
The isolated queue adapts #219 for Solidity 0.8.30 and fee credits: each
consumed item's fee is credited to the batch submitter, and each unconsumed
item's fee can be credited to its original payer after escape. Credits are
withdrawn separately from TAO principal. This policy and transfer behavior
still require independent review and native-runtime qualification; do not fund
or enqueue value. There are no outbox payout, refund, or
escape redemption entrypoints. Freeze protects future intake but does not
recover any existing principal. Later refunds must authenticate all original
deposit fields against adjacent prefixes or retained on-chain records.

Anchor-based maturity differs from #205 publication-block timing and still
requires guest interoperability review. The duplicated #219 and #270 sources
are draft snapshots; reconcile with their upstream branches before merging.
Tests use mock precompiles and a mock verifier; they establish no runtime or
proof properties. The v2 files are unchanged.
