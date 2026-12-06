<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Replay publication integration primitive

`ReplayPublication` is an abstract, nondeployable integration primitive, not a
vault, sequencer, proof verifier, settlement contract, or production protocol.
It stores the abstract hook's output for the envelope bytes supplied to its
internal method, records the L1 inclusion block context separately, and emits
those envelope bytes (not the entire outer transaction calldata). That output is
a full digest of the bytes only if the concrete override actually computes one.
No choice has been made between SHA3, Keccak, or another benchmarked commitment. The Keccak implementation in the test is
only a test fixture, not a production choice.

The final vault must choose and pin a reviewed domain and commitment, constrain
the size using an immutable execution policy, validate predecessor and queue
cutoff, domain, policy, current head, epoch and mode, and bind the stored record
and the guest-derived digest of exactly the canonical bytes to its proof public
values. It must verify the pinned guest proof before atomically advancing the
head and associating it with that publication. A local publication ID is not
globally unique, and record existence does not imply proof acceptance.
All of these requirements are absent here. This component does not authenticate
an execution spec, decode or validate an envelope, check finality, or guarantee
long-term archival availability. It must not be deployed or funded as-is.

The canonical ExecutionSpec, replay envelope, publication ID/public-values
format, guest key and accepted proof association are not frozen. In particular,
this temporary sequential ID and Solidity struct are internal bookkeeping, not
a proposed cross-language wire encoding. Publication time and height are
captured by L1 and are not included in the caller's precomputed envelope.

## Required future replay semantics

The future typed replay format must distinguish forced queue entries from the
sealed transaction list. An ordinary `Discard` is excluded from the sealed
transaction list. A forced `Discard` is a separate proof-bound consumed-item
outcome: the guest re-verifies the discard reason, advances the forced cursor,
and leaves the execution state root unchanged for that item. Its work counts
against the forced reservation. Merely advancing a cursor or repeating a
caller-supplied reason is not sufficient. This primitive does not implement
or verify these semantics.

The owner-selected cost proposal in [#218](https://github.com/junhoyeo/ranvier/pull/218)
is uncalibrated and unenforced. It sums each consumed item once: a kept
transaction costs `A[auth_kind] + B * signed_bytes + C * gas_used`; a forced
Discard costs `D_discard + B * signed_bytes`. Ordinary Discards are excluded.
The batch-wide `W` term covers the canonical total batch witness bytes,
including rows used for forced Discards, with no per-item witness attribution
or separate `S` term. `W` covers authenticated parent-witness staged bytes.
The sequencer and guest must require the exact due forced prefix before
ordinary work, then admit ordinary items only while the same checked sum fits.

The proposed liveness inequality is
`F + W * max_batch_witness_bytes + K * (B * max_tx_bytes + max(D_discard, A_max + C * max_forced_gas_limit)) <= batch_budget`.
`K` caps consumed forced items, including both Keep and Discard. The independently
pinned `max_forced_gas_limit` bounds the Keep branch only; it is not decoded or
charged for malformed Discard input. Forced Keep queue membership, prefix and
cursor work must be covered by the existing `F`/`W`/`B`/`A` terms, including
queue-proof bytes where `W` applies. The fixed cost, coefficients, maxima,
structural caps and budget must be independently pinned and qualified by the
execution policy. In-batch overlay code needs a qualified
work bound covered by `B`/`C` or an explicit cap; the cap alone is not a work
charge. The guest computes and proves the successor cursor; only the vault
advances the L1 cursor after proof acceptance. This component does not enforce
the inequality, inspect witness rows, prove a cursor or advance one.
