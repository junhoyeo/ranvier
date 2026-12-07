<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# V3 atomic settlement draft

Private development artifact only. **Do not deploy or fund.** The constructor
pins a supplied spec digest and config independently: it does not authenticate
that its queue, minimum deposit, verifier or other parameters match the
finalized ExecutionSpec. The inbox fixes deposit maturity at two L1 blocks and the provisional per-batch
cap at 4. Both require spec and guest agreement. The estimated combined
worst case is 1,417,060,648 work against the provisional 1,500,000,000 budget;
these are uncalibrated estimates, not proven capacity or liveness. The
owner-selected issuance work model is D_issue(0) = 0 and, for positive n,
D_issue(n) = D_issue_base + n * D_issue_per. The guest must derive and enforce
this cost from the pinned spec; the vault does not calculate it. This draft
must not be funded. A codehash does not qualify a verifier or
prove it is a non-proxy. No real proof, native deposit, transfer, refund, exit
claim, direct JMT proof or custody behavior has been qualified for this v3.
The minimum deposit is an uncalibrated immutable constructor placeholder; do
not interpret tests as approval of any amount.

The isolated inbox adapts #205's native-value forwarding and deposit prefix
semantics to permissionless callers, preserving refund identity via 0x80c.
The settlement/custody base is abstract and cannot be deployed. A separate
abstract adapter composes draft #274 balance and #227 recipient proofs against
the same frozen root and owner; it still requires profile authentication, and
a hook alone does not establish it. Only the test subclass supplies a mock
resolver. No deployable production implementation or qualified real JMT exit
exists here. Before decoding, the adapter checks canonical outer and nested ABI
layout and parses the exact 39-byte #283 provisional policy: 8 total rows,
256 siblings per proof, 4096 bytes per value and 81920 bytes of full call data.
The policy hash is Keccak256 of the exact canonical 39 policy bytes, without
an inner domain. The vault commits to Keccak256 of ASCII
`ranvier/v3-spec-commitment/v1` (no NUL), full-spec SHA3-256, and policy hash. The guest must derive both hashes from its same compiled enforced spec.
The vault cannot independently authenticate a deployer-selected full-spec
hash or establish that a real guest enforces it; qualification is mandatory.
Numeric limits are not constructor arguments, and the adapter is abstract. The current
schema has exactly six proofs. Solidity `abi.encodeCall` measures its six-row
maximum at 75716 bytes. The row cap of eight is a ceiling, not a request to
accept a different, dynamic witness format. Limits and parser require independent review, finalized spec binding,
and native fixture margin before funding. The proposed narrow resolver covers only the
account's legacy CoinStore<TaoCoin> and inline primary FungibleStore, added
with checked arithmetic under one account nullifier. It excludes secondary,
contract-held, and escrow balances, which remain locked. The new v3 genesis
and ExecutionSpec must pin feature flags 36, 50, 67 and 68 off and TaoCoin
non-dispatchable; the frozen-root proof must authenticate absence of both
DispatchFunctionStore and ConcurrentFungibleBalance. These assumptions,
creation-path analysis, bytecode/native fixtures, and payment/AMM parity under
the new profile are unverified; no production resolver is qualified. The constructor's
existential reserve amount is an unqualified parameter and must be tied to
the finalized spec.

The isolated queue adapts #219 for Solidity 0.8.30 and fee credits: each
consumed item's fee is credited to the batch submitter, and each unconsumed
item's fee can be credited to its original payer after escape. Credits are
withdrawn separately from TAO principal. This policy and transfer behavior
still require independent review and native-runtime qualification; do not fund
or enqueue value. Outbox payout and the unconsumed-deposit refund path use
native transfer calls, but those calls and rollback are unqualified. Refunds
authenticate original fields against the adjacent prefixes. There is no
qualified escape redemption. Freeze
protects future intake; escape accounting has no production resolver.

The vault accepts only `ALPHA_EMPTY = Keccak256("ranvier/v3/alpha-effects/none/v1")`
with no trailing NUL. This L1 constant check does not prove that Alpha effects
are absent: the guest must reject every kept Alpha write or event using a
complete independently reviewed address/tag inventory. That inventory and
guest enforcement are not yet qualified.

The owner-selected v3 fee policy targets a frozen escrow holder and a
TransferRef-only epilogue. `feeAccountTransferred` increases by gross G,
`escrowDeposited` by gross D, and `escrowRefunded` by gross R. The intended
holder invariant is H = cumulative `feeAccountTransferred - escrowRefunded`.
**The current holder-freezing assumption is disproven:** a public transfer
path remains. The invariant and native reserves are not established; no funding
or deployment is permissible until that path is corrected and reviewed. L1's
nonnegative counter check is only a provisional arithmetic policy, not proof of
the actual holder balance. Guest enforcement, authenticated G/D/R and balance
deltas, a new profile, and reserve tests remain required. The #205 R=0
semantics and #270 boundary byte encoding remain unchanged.

The vault checks the forced start index against its cursor and the proof-bound
end accumulator against the queue checkpoint. The guest must recompute the
unambiguous hash chain from the actual starting checkpoint and exact ordered
items; equality at the end relies on collision and second-preimage resistance
of Keccak256, including the identity case for an empty range. The deposit old
and new boundaries similarly bind the SHA256 prefix chain and exact records.
This is a design assumption, not established guest execution: the real guest
must derive and prove these chains before use.

Anchor-based maturity differs from #205 publication-block timing and still
requires guest interoperability review. The queue is a draft #219 snapshot and must be reconciled with upstream before
merging. The transition codec imports the merged canonical #270 library.
Tests use mock precompiles and a mock verifier; they establish no runtime or
proof properties. The v2 files are unchanged.
