<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Replay publication integration primitive

`ReplayPublication` is an abstract, nondeployable integration primitive, not a
vault, sequencer, proof verifier, settlement contract, or production protocol.
`DAEnvelopeCommitment` implements the owner-approved commitment:
`Keccak256("ranvier/da-envelope/v1" || 0x00 || u64be(length) || envelope)`.
The length is the number of envelope bytes, not outer calldata. Values exceeding
u64 are rejected; the final ExecutionSpec must also pin a tighter practical cap.
`ReplayPublication` records this commitment and the L1 block context separately,
and emits the envelope for this standalone experiment. The recorder is not a
drop-in vault component. Normal v3 admission uses the top-level submission
calldata and does not emit the full envelope.

The future vault must recompute the commitment from the exact DA calldata in
the **same proof submission**. The selected design requires a direct EOA
submission, so the exact envelope is recoverable from the top-level transaction
calldata without emitting it again. A previously stored record is not a
substitute. `msg.sender == tx.origin` alone does not establish this property on
chains supporting EIP-7702 delegated account code. The selected guard requires
both `msg.sender == tx.origin` and `msg.sender.code.length == 0`. Tests must
include a 7702-style `vm.etch` negative. The guard and top-level calldata
recovery require target-runtime qualification, including delegated-code
behavior; this abstract primitive does not enforce either one.
It must constrain the size using the pinned execution policy, validate predecessor
and queue cutoff, domain, policy, current head, epoch and mode, and compare its
recomputed commitment with the guest public values. The guest must derive that
commitment from the same canonical bytes it actually executes. The vault must
verify the pinned guest proof before atomically advancing the head and associating
it with that publication. A local publication ID is not
globally unique, and record existence does not imply proof acceptance.
All of these requirements are absent here. This component does not authenticate
an execution spec, decode or validate an envelope, check finality, or guarantee
long-term archival availability. It must not be deployed or funded as-is.

The replay envelope, selected ExecutionSpec, guest key and accepted proof
association are not finalized. #270 supplies the 906-byte public-values codec,
but the proof binding is still open. Deployment also depends on resolving the
genesis and instance dependency described in #289. In particular,
this temporary sequential ID and Solidity struct are internal bookkeeping, not
a proposed cross-language wire encoding. Publication time and height are
captured by L1 and are not included in the caller's precomputed envelope.
The current guest has no matching commitment hook or accepted-proof ABI; these
vectors test only Solidity/Python preimage and OpenSSL Keccak parity, not guest
execution or proof acceptance. The digest does not itself bind instance, chain,
predecessor, execution spec or any other context; proof public values must bind
those fields separately.

Reproduce the independent digest vectors with OpenSSL 3 with KECCAK-256 support:

```sh
python3 tools/replay-da-bench/v3_vectors.py write /tmp/new-da-vectors
openssl dgst -KECCAK-256 -binary /tmp/new-da-vectors/empty.preimage > /tmp/new-da-vectors/empty.digest
openssl dgst -KECCAK-256 -binary /tmp/new-da-vectors/abc.preimage > /tmp/new-da-vectors/abc.digest
openssl dgst -KECCAK-256 -binary /tmp/new-da-vectors/binary.preimage > /tmp/new-da-vectors/binary.digest
openssl dgst -KECCAK-256 -binary /tmp/new-da-vectors/long.preimage > /tmp/new-da-vectors/long.digest
python3 tools/replay-da-bench/v3_vectors.py verify /tmp/new-da-vectors
```

## Required future acceptance binding

The owner-approved design requires guest public values to bind the DA digest,
forced cursor range `(from, to]`, the queue accumulator at `to`, and the L1
anchor block number. The proof must bind the prefix domain and instance. At
acceptance the vault must recompute the DA digest from calldata in that same
proof submission, match `from` to the current accepted cursor, require the anchor
to be no earlier than the last accepted anchor, strictly earlier than the current
block, and at most `N` blocks old, and match the proven accumulator at `to` to
its stored queue prefix. The vault stores the last accepted anchor. An anchor
equal to the current block is rejected, so the cutoff covers a completed block.

Queue entries use zero-based indices `i`. The vault computes `due_at_anchor` as
the number of entries with `enqueue_block[i] + delay <= anchor`. Cursor counts
use `(from, to]`; the corresponding entry indices are `from` through `to - 1`.
Let `m = min(K, max(0, due_at_anchor - from))` and `n = to - from`. Require a
contiguous FIFO prefix with `m <= n <= K`, using checked, underflow-safe
arithmetic. Optional early entries with `i >= due_at_anchor` are permitted only
when `enqueue_block[i] <= anchor`; no post-anchor entry may appear. The anchored
snapshot includes all entries enqueued in blocks up to and including the completed
anchor block, ordered within each block by queue index. The guest sees only the
specified anchored snapshot. `acc[j]` is the accumulator after `j` enqueues: the guest commits
`acc[to]`, and the vault compares it to storage.

Items that first become due after the anchor are not required in this batch;
if already enqueued by the anchor they may be consumed early, otherwise they
wait for a later batch. The prover does not need to predict a future L1 block. If the oldest item remains
unconsumed when `current_block > enqueue_height + delay + N + grace`, anyone
may trigger objective escape. Once the oldest item is objectively overdue, the
future vault must reject proof admission and enqueues even before anyone calls
the escape trigger. Equality is not yet eligible. `N` must cover qualified
proving latency. `N` and the grace
period are uncalibrated placeholders; liveness is not unconditional when a batch
or prover is unavailable. Future tests must cover due exactly at and one block
before the anchor, accepted early entries, rejected post-anchor entries, `n > K`,
`n < m`, cursor regression, stale anchors, rejection of `anchor == current_block`,
and the exact escape-expiry boundary.

This primitive implements none of the anchor, queue, proof, age or accepted-head
checks. The guest and vault must still implement and qualify the bindings to the
public-values codec and the queue prefix. Until then no record in this module
is proof acceptance or authorization to advance a cursor.

## Required future replay semantics

The future typed replay format must distinguish forced queue entries from the
sealed transaction list. An ordinary `Discard` is excluded from the sealed
transaction list. A forced `Discard` is a separate proof-bound consumed-item
outcome: the guest re-verifies the discard reason, advances the forced cursor,
and leaves the execution state root unchanged for that item. Its work counts
against the forced reservation. Merely advancing a cursor or repeating a
caller-supplied reason is not sufficient. Only legacy `Ed25519` and
`SingleSender{AccountAuthenticator::Ed25519}` are eligible for a forced Keep;
both are the same single-signer kind and have no fee payer. Other forced
authenticator shapes require a proof-bound forced Discard charged at
`D_discard + B * signed_bytes`; the cursor advances and the state root stays
unchanged for that item. `FeePayer` with Ed25519 sender and payer and **zero
secondary signers** is ordinary-only. It has at most two signers but up to
three signature-verification attempts, so its fixed allowance is `3A`. Reject
all other authenticator shapes from ordinary batches; on the forced path they
are a proof-bound Discard. This primitive does not implement or verify these
semantics. The v6 policy (#218, updated by #284) assigns `SingleEd25519 = 0`
and `FeePayerEd25519 = 1`, with provisional fixed allowances `A` and `3A`.
The v6 policy remains `NotQualified`, not a
finalized or deployed policy. Classification checks shape only: it does not
verify a signature or authenticate a queue item.

The owner-selected cost proposal in [#218](https://github.com/junhoyeo/ranvier/pull/218)
as updated by #284 is uncalibrated and unenforced. The batch cost is
`F + D_issue(deposit_count) + W * total_batch_witness_bytes + sum(item_cost)`. Each
user Keep costs `A[auth_kind] + B * signed_bytes + C_exec * execution_gas +
C_io * io_gas`; a forced Discard costs `D_discard + B * signed_bytes`. System
issuance enters only through its own charge, not user A/B/C terms. The
provisional deposit cap is four. `D_issue(0) = 0`; for positive counts,
`D_issue(n) = D_issue_base + n * D_issue_per`.
Ordinary Discards are excluded. Each item is counted once.
The batch-wide `W` term covers the canonical total batch witness bytes,
including rows used for forced Discards, with no per-item witness attribution
or separate `S` term. `W` covers authenticated parent-witness staged bytes.
The sequencer and guest must require the contiguous anchored FIFO prefix
satisfying `m <= n <= K` before ordinary work, then admit ordinary items only
while the same checked sum fits.

The proposed liveness inequality is
`F + D_issue(max_deposits) + W * max_batch_witness_bytes + K * (B * max_forced_tx_bytes + max(D_discard, A_max + C_exec * max_forced_execution_gas + C_io * max_forced_io_gas)) <= batch_budget`.
`K` caps consumed forced items, including both Keep and Discard. The independently
pinned forced byte cap applies to both, while the separately pinned execution and
IO gas component maxima bound the Keep branch only; gas components are not
decoded or charged for malformed Discard input. Forced Keep queue membership, prefix and
cursor work must be covered by the existing `F`/`W`/`B`/`A` terms, including
queue-proof bytes where `W` applies. The fixed cost, coefficients, maxima,
structural caps and budget must be independently pinned and qualified by the
execution policy. In-batch overlay code needs a qualified
work bound covered by `B`/`C_exec`/`C_io` or an explicit cap; the cap alone is not a work
charge. The guest computes and proves the successor cursor; only the vault
advances the L1 cursor after proof acceptance. This component does not enforce
the inequality, inspect witness rows, prove a cursor or advance one.
