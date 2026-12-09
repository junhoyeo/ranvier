<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Recursive aggregation v3

Status: local integration of one generic serial Move guest, compressed child
proofs, a recursive aggregate Groth16 runner, and a concrete native Subtensor
vault. The execution profile remains provisional. Actual verification evidence
is recorded separately from the implementation in
[the local report](../evidence/recursive-aggregation-326-local.md).
The private-chain two-child flow has produced an accepted aggregate and a
40,000-rao native withdrawal, independently authenticated by stored GRANDPA
at block 3072. This is local qualification, not production deployment or a
distributed-prover performance result.

Normal node ingress is not yet wired to this pipeline. The separate
[continuous runtime plan](runtime-v3/PLAN.md) specifies atomic execution/job
persistence, scheduling, finality, claims and crash recovery; it is a proposed
implementation plan, not additional runtime completion evidence.

The fixed-width aggregate public value is `1041` bytes under
`ranvier/v3/aggregate/v1\0`. It represents a contiguous list of canonical
906-byte `ranvier/v3/transition/v1\0` child public values. Its successor is
`SHA-256` of the final raw child public value; it is never the hash of the
aggregate encoding. The Rust, Solidity, and independent Python reference
vectors use this same layout.

## What the helper establishes

The composer accepts at most 64 children, all under one source-pinned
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
child's `(index, forced_to, forced_acc_to)` endpoint, so admission checks every interior forced checkpoint against the queue.

The vault receives every exact envelope in calldata and recomputes its DA
commitment before comparing the aggregate composition. The aggregate digest
alone does not establish availability.

## Generic execution and admission

`proofs/general-move-v3` embeds one execution profile and executes arbitrary
signed Move entry functions serially. Requests supply the context, exact DA
envelope, and authenticated sparse JMT witness. The guest authenticates the
state boundary, executes deposits and user transactions, derives storage
principal and fee changes, extracts withdrawal obligations from actual events,
and commits the next root and all 906 public bytes. Kept aborts and out-of-gas
transactions retain their actual epilogue accounting.

The genesis has zero TaoCoin supply and an unbound deposit cursor. A bind-only
first child writes the deployment instance without moving funds. Its aggregate
opens the L1 inbox; subsequent deposits are checked against L1 prefix records.
A failed issuance advances the authenticated deposit prefix only when its typed
VM error is eligible for refund, preserving supply and creating a deposit-refund
outbox obligation. Witness, invariant, and materialization failures do not take
that fallback.

Forced items are bounded and authenticated in queue order, including malformed
or policy-invalid items that consume their queue position without a kept VM
output. The queue's byte/work reservations match the embedded profile. Valid
forced transactions execute under the bounded gas policy.

`contracts/v3-settlement` authenticates every child context, DA envelope,
deposit prefix, forced checkpoint, and outbox descriptor. The immutable
codehash-pinned composer constructs the same aggregate bytes as Rust. The vault
makes one Groth16 verifier call, advances by the child count, and records each
child outbox for native TAO redemption and replay protection. A separate
composer keeps the vault within EIP-170 and EIP-3860 deployment limits.

Module loading performs cold bytecode verification. Verify-once remains an
optional optimization requiring a verified genesis under the exact
verifier/configuration identity and full verification of every new publication.
It never replaces cryptographic verification of child SP1 proofs.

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

`proofs/settlement-aggregator/child_identity.rs` pins the generic ELF SHA-256
and its machine key. Host stages reject a substituted ELF or key; the guest
uses that key for deferred verification. L1 separately pins the aggregate
program's BN254 `bytes32` key. These key encodings are not interchangeable.

The [local integration tools](../../tools/recursive-integration/README.md)
implement bind proof → vault initialization → actual deposit → two consecutive
application children → recursive Groth16 → head advancement → native withdrawal.
Every proof stage preserves independent native output, input digests, the SDK
proof, and exported L1 bytes. Stored GRANDPA evidence supplements RPC receipts.

## Remaining qualification

Real execution, proof generation, recursive verification, L1 acceptance and
native payout are distinct gates. The evidence report records which completed.
The profile's provisional values require separate policy finalization and audit.
Measure child compression, aggregation, wrap/Groth16, and L1 costs at 2/8/32/64
children before claiming a throughput or cost improvement. A distributed GPU
scheduler is a separate service; it is not required for the local integration.
