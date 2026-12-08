<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Recursive aggregation v3

Status: experimental codec/composition helpers, a native cold-replay primitive,
and a disabled SP1 aggregation guest with its host input adapter. This document
does not change L1 admission, deploy a verifier, or claim that a generic v3
child proof exists today. This is the first implementation slice of issue #326.

The fixed-width aggregate public value is `1041` bytes under
`ranvier/v3/aggregate/v1\0`. It represents a contiguous list of canonical
906-byte `ranvier/v3/transition/v1\0` child public values. Its successor is
`SHA-256` of the final raw child public value; it is never the hash of the
aggregate encoding. The Rust, Solidity, and independent Python reference
vectors use this same layout.

## What the helper establishes

The helper accepts at most 64 diagnostic children, all under one caller-pinned
generic Move VM child guest and its SP1 deferred-verification key represented
by eight canonical KoalaBear field words. It rejects an all-zero key and a word
at or above `0x7f000001`. This word array is not automatically interchangeable
with an L1 BN254 verifier-key `bytes32` representation.

It checks the common chain, vault, queue, instance, execution-spec digest,
epoch, mode, and anchor block. It checks height and raw-child-digest
predecessor linkage, state root/version and TAO-boundary continuity, forced
cursor continuity, checked totals, field monotonicity, the empty-outbox rule,
the fixed no-Alpha-effects tag, and progress. Mode zero may consume a nonempty
forced prefix. A child exposes only an end forced accumulator, so adjacent end
accumulators are not compared as if they were start/end pairs.

Reserve values are cumulative. At each endpoint,
`escrow_refunded <= escrow_deposited` and
`escrow_refunded <= fee_account_transferred`. These are cumulative comparisons:
a child may refund more than its own fee increment if its earlier accumulated
fee and escrow balances cover the refund. The helper deliberately does not add
a false per-child `delta refund <= delta fee` rule.

## Ordered commitments

The aggregate commits to the exact child count and zero-based ordered entries
with SHA-256 raw concatenation and big-endian integers. The child fold commits
the child key, count, index, and hash of every raw child value. Independent
folds commit each height's outbox descriptor, DA commitment, output digest,
and Alpha-effects digest. A separate forced-checkpoint fold commits every
child's `(index, forced_to, forced_acc_to)` endpoint, so an eventual queue-aware
verifier cannot silently skip an interior forced membership check.

The DA fold is an integrity commitment only. A future L1 verifier must
recompute DA from the exact envelopes it receives; it cannot infer availability
from this aggregate digest.

## Required future admission work

This codec is non-admissible until a generic guest proves sequential
deposit-prefix derivation from exact DA-bound records and L1 checks every
child's policy and context. In particular, future admission needs the exact
per-height outbox list and the typed per-child forced checkpoint list, followed
by queue authentication for every checkpoint.

An initial generic Move guest can perform full bytecode verification when it
loads modules. Verify-once is an optional optimization: skipping that work
requires a verified genesis under the exact verifier/configuration identity
`G` and full verification of every later publication under that same identity.
It never replaces cryptographic verification of child SP1 proofs. None of those
conditions is provided by the codec, vectors, or diagnostic composition helper.

## Reproducing the vector

`python3 tools/generate_v3_aggregate_vectors.py --check` validates the
independent synthetic fixtures in `fixtures/v3-aggregate/`. They are not Move
executions, DA evidence, SP1 proofs, or settlement-authorizing values.

## SP1 proving stages

After serial execution fixes each chunk's pre-state and witness, independent
workers produce core STARK proofs and compress each child into an SP1 recursive
proof. SP1 6.10.0's `SP1Stdin::write_proof` takes those **Compressed** proofs
and their matching machine keys. The aggregator recomputes SHA-256 of each raw
child payload and requests deferred verification through `verify_sp1_proof`.
SP1's recursion circuit performs the cryptographic child verification. Only
the aggregate needs the final wrap and Groth16 stages; per-child compression
remains part of the cost.

`proofs/settlement-aggregator/child_identity.rs` is source-controlled and has no
qualified child key yet, so the checked-in shell fails closed. The generic
cold replay helper has a separate diagnostic domain and cannot be substituted
for a 906-byte v3 child. No production key, L1 aggregate admission, or recursive
proof qualification is introduced by this change.

## Remaining implementation sequence

1. Derive every 906-byte transition field inside one serial generic Move guest:
   authenticated TAO accounting and no-Alpha effects, pinned execution policy,
   exact DA envelopes, forced inputs, deposit-prefix records, and outboxes.
   Authenticate the external ledger version and storage-usage assumptions of
   the current diagnostic replay. Qualify publish-then-call and kept failures.
2. Produce two consecutive compressed child proofs from that guest, record the
   actual ELF and machine key, and review the source pin before enabling it.
3. Prove the aggregator with those children through Groth16, independently
   verify it, and reject substituted keys/public values, reordered or missing
   children, and broken state/accounting continuity at the proof level.
4. Add L1 admission that authenticates each typed DA/forced/outbox descriptor,
   advances the height by the child count, and records the last child digest
   as the accepted head. Test deposits and claims against the actual proof.
5. Measure child compression, aggregation, wrap/Groth16, and L1 costs for
   2/8/32/64 children before claiming throughput or cost improvements.

The old v2 payment guest remains a regression fixture. Neither its successful
Groth16 proof nor the synthetic aggregate vector satisfies steps 1–3.
