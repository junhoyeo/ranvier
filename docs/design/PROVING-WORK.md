<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Proving-work accounting: measurement and design plan

**Research in progress. This document does not establish a safe proving bound,
fee schedule, or deployment readiness.** Existing numbers below are observations
of specific historical diagnostic guests, not measurements of this revision.

## Decision

Keep existing Move fee behavior unchanged during calibration. Introduce a
separate deterministic proving-work unit, with transaction and batch limits,
computed by the same execution rules in native and guest. After calibration,
convert the proving charge to ordinary gas units within the signed
`max_gas_amount` and `gas_unit_price`; direct its non-refundable portion to a
spec-defined prover or fee recipient. A limit alone does not ensure that fees
cover the cost of proving a full batch. No limits, unit weights, price,
distribution implementation or coverage are selected in this document.

The intended exhaustion semantics are: intrinsic charges are checked before
execution and over-limit transactions are discarded; dynamic charges during
execution exhaust the existing gas-meter path and produce its ordinary kept
out-of-gas outcome; a batch exceeding its cumulative limit is rejected by both
native admission and the guest. The exact integration, failure behavior and
fee treatment remain to be specified and tested. Batch input authentication
and root construction happen outside VM callbacks and require deterministic
precharges and input limits before expensive work. Close or split a batch
before including a transaction that exceeds its remaining capacity; do not
charge or reclassify it merely because of its position in a batch. Reserve
bounded work for abort and fee cleanup and final commitment construction.

The pinned execution specification must commit to the meter version, all
weights and limits, the fee policy, and rounding and overflow rules. Native and
guest must apply identical rules and derive the same charges and outcomes,
including kept aborts, out-of-budget attempts and failed publishes. Shared
work and caches must have deterministic attribution independent of node-local
cache state. Do not charge a transaction for a witness supplied by the prover
without first defining a canonical witness construction and attribution rule.
A malformed, oversized or redundant witness must not allow unbounded work
before its own validation and resource checks.

## Accounting coverage required

A complete meter needs defensible bounds for all guest work, not merely the
Move gas consumed by successful user code. The following are design obligations,
not implemented features:

- Batch input decoding, fixed setup, public values, output commitments, and
  signature and transaction admission. Define how the fixed batch charge is
  allocated, including empty or partially filled batches.
- Authenticated state witnesses: path validation, hashing, proof nodes, keys,
  bytes, absence proofs, and state-root updates, including cold and repeated
  reads and writes. Cap input size and check the cap before expensive parsing.
- Module bytes, dependency graphs, loading, deserialization and linking;
  publish and upgrade verification including type and dependency complexity.
  The intended v1 verify-once rule relies on an immutable verifier identity
  bound by the proof's public values to the vault's pin, audited genesis under
  that identity, and an in-proof per-transaction bijection between verified
  publishes and module writes, including an in-batch overlay. It does not add
  per-module certificates or identity lookups. These conditions are not
  established by this document. A future governance transition must re-verify
  every module, including the framework, in dedicated metered system batches
  in dependency/SCC order before ordinary transactions resume. For an
  ever-funded instance, use a newly pinned domain and an opt-in migration
  preserving old exits; do not change immutable framework semantics or verifier
  identity in place. This transition is a design requirement, not implemented
  here.
- Every enabled Move bytecode and native, including size-dependent vector,
  serialization, table, hash and signature operations. Record their input
  sizes and other relevant complexity measures, not just invocation counts.
- VM prologue, epilogue, failure paths, events, writes and fees. Include work
  performed before an out-of-gas or proving-budget abort.

Measurements can reveal underpricing but do not, by themselves, prove a
worst-case upper bound. Bound the permitted inputs and algorithmic complexity,
validate the chosen conservative weights against adversarial and held-out
fixtures, and document residual assumptions. Neither a ratio on existing
fixtures nor a transaction gas limit alone establishes the batch bound.

## Existing observations

These reports use SP1 6.10 local execution. PGU is a normalized SP1 execution
estimate, not proof time, a monetary price, or a proven worst case.

| Historical revision and fixture | RV64 steps | PGU | Source |
| --- | ---: | ---: | --- |
| #188 tip `1d71844`, pinned two-payment capture | 38,596,533 | 45,444,218 | [Status](../STATUS.md) |
| Batch study base `79cb786`, 1 payment | 33,782,791 | 40,483,770 | [Batch profile](BATCH-PROFILE.md) |
| Batch study base `79cb786`, 100 payments, including one kept abort | 564,511,888 | 555,124,021 | [Batch profile](BATCH-PROFILE.md) |

The latter rows belong to a diagnostic batch guest and are not the frozen
settlement public-value format. Their endpoint difference also changes fixture
composition; it is not a per-instruction model or a worst-case bound. The
batch study estimates fixed cost by fitting samples, not by directly measuring
an empty batch. Its middle fixture includes a withdrawal. Its sampling misses
precompile-internal proving costs. See the linked study for ELF identity and
method. #208's CLMM observations use a different, unsound diagnostic guest
with an insecure RNG warning; they are useful for workload selection, not a
production calibration. See [status](../STATUS.md).

## Measurement and acceptance plan

1. Build a reproducible guest from a detached snapshot of a pushed commit.
   Record commit, tree status, ELF hash, toolchain and dependency identities,
   fixture hashes, commands, machine and SP1 version. Report exit status and
   compare public outputs against the native replay.
2. Measure matched baseline and workloads over multiple sizes for each enabled
   instruction class, native, storage shape, module size and dependency depth,
   and batch size. Keep setup and operation increments separate; repeat with
   cold and warm caches. Capture both cycles and PGU and distinguish estimator
   results from actual proof generation. Include failure and abort paths.
3. Instrument actual work in shared native/guest execution, including the
   paths above. Conservatively precharge before expensive operations and
   allocations, or use bounded interruptible chunks. Define budget-exhaustion
   semantics in the execution spec before changing transaction outcomes. Check limits before committing
   effects and enforce aggregate batch limits and byte caps deterministically;
   specify rollback and fees for each exhaustion point.
4. Run adversarial cheap-gas loops, vector and hash/signature spam, large
   publishes and deep dependencies, plus mixed batches and boundary tests.
   Report measured maximum cycles and PGU per unit and what the measurements
   do and do not bound. Compare identical native and guest accounting and fees.
5. Evaluate payment, AMM, Aave, wallet and publish fixtures. State a prover
   price and fixed-cost allocation as explicit assumptions, calculate collected
   gross payer debit, net charge, burn and amount actually payable to the prover
   separately, and compare the latter with estimated proving expense in the
   same currency. Current test gas is burned, not prover revenue; chain184
   fee-holder inflow also includes refundable storage principal, not just
   earnings. The proposed proving charge must fit the existing signed sender
   or sponsor gas liability. A coverage conclusion requires an implemented
   distribution rule, price and defensible cost model.
6. Bound cumulative guest allocation, memory, shard shape and other prover
   resources separately; cycles and PGU alone do not establish those bounds.
   A target-independent logical allocation meter needs a justified upper bound
   on actual guest bump allocation, and an allocator-spam test. Run qualified
   representative end-to-end proofs and report limits and assumptions.

No microbenchmarks, coefficients, bounds, fee estimates, or implementation are
claimed by this plan. Admission must not depend on environment flags.
