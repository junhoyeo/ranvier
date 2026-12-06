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

Future work accounting uses the total batch witness bytes, including rows for
forced Discards outside the sealed transaction list, not per-item witness
attribution. Forced coverage must satisfy the policy inequality
`F + W·max_batch_witness + K·(A_max + B·max_tx_bytes + C·gas_limit) <= budget`,
where `K` is the policy's required forced-item coverage and `W` covers
authenticated parent-witness staged bytes. The fixed cost, coefficients,
maxima and budget must be defined and qualified by the execution policy.
In-batch overlay code must be covered by the `B`/`C` terms or an explicit cap.
A byte cap alone is not a work charge: its qualified worst-case work must fit
within the inequality's terms and budget. The guest computes and proves the
successor cursor; only the vault advances
the L1 cursor after it accepts the proof. This component does not inspect witness
rows, enforce the inequality, prove a cursor or advance one.
