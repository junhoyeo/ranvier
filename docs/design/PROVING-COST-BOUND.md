<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Batch proving-cost bound from witness bytes and Aptos gas

**Owner-selected design; not yet calibrated or enforced.** The proposed bound
for an accepted batch is:

```text
batch_cost = F + D_issue(deposit_count)
           + W * total_batch_witness_bytes + Σ consumed_item(item_cost)

Kept transaction: item_cost = A[auth_kind] + B * signed_bytes + C_exec * execution_gas + C_io * io_gas
Forced Discard:   item_cost = D_discard + B * signed_bytes
```

The sum contains each user Kept transaction and each separately proven forced
Discard exactly once. System issuance enters only through D_issue(deposit_count), not
through the user A/B/C terms. Ordinary discarded candidates are excluded. D_discard is
an uncalibrated, pinned constant for re-verifying a forced discard reason.

No new VM event observer is used. The previous observer-led proposals in
`PROVING-WORK-INTEGRATION.md` and `PROVING-WORK-ATTEMPT.md` are historical,
not current implementation requirements. No coefficient, schedule, budget
or safety margin has been qualified; the inequality is not yet a demonstrated
proving bound or authorization to open deployments.

## Meaning and authoritative inputs

The single independently pinned `ExecutionSpec` binds F, W, each permitted
`A[auth_kind]`, B, C_exec, C_io, D_discard, D_issue_base, D_issue_per_deposit,
the maximum deposit count, their units and rounding, budget and structural caps,
authenticator allowlist/count, exact gas schedule, feature/verifier config,
implementation identity and outcome rules. Coefficients are nonnegative;
both the liveness inequality and settlement check use the same pinned,
fixed-width checked arithmetic and rounding. F, W and B must cover the
applicable DA and framing work, not just the fixed hash base. A witness never supplies spec
values. A v3 vault pins the spec hash and the guest commits it. Calibration
fields remain `Placeholder` and finalization fails closed until qualification.
The policy's version 6 BCS schema replaces all earlier draft layouts, including
intermediate version 2, 3, 4 and 5 drafts. Those drafts are abandoned; their spec digests
are not valid for this layout. A new execution-spec digest is required and
there is no implicit migration.

* `F` is the per-batch fixed allowance for setup, root/witness verification
  base and DA hash base. It must also account for any fixed finalization work.
* `D_issue(0) = 0`; for positive n, `D_issue(n) = D_issue_base + n *
  D_issue_per_deposit`. The selected cap is four ordered deposits per batch.
  F is the general batch allowance, distinct from issuance. The guest must
  authenticate each record, its maturity and the old prefix and enforce the
  count. These provisional terms are not calibrated by a variable-count guest.
  Historical whole-wrapper samples overlap other work, so this additive model
  does not independently identify issuance cost.
* `total_batch_witness_bytes` is the byte length of the canonical sealed witness
  the guest receives and authenticates. This is one batch-wide charge, not a
  sum of per-transaction estimates. Specify exact byte framing and ensure the
  sequencer and guest use the same witness and deterministic encoding. Root
  authentication alone is not a proof that two encodings have equal cost.
* `W` covers variable witness/proof/state-read and root-update work bounded by
  those bytes and the pinned structural limits. Staged code read from the
  authenticated parent state is covered as witness data. If code-bearing
  witness rows are costlier, use the larger justified code-derived coefficient
  as W for all witness bytes in this formula. A row-type-dependent W would be a
  separate future model decision. Do not add the dropped S term or count the
  same bytes twice.
* `A[auth_kind]` is the per-transaction fixed allowance for the specified
  allowed authenticator configuration, including its allowed maximum signer
  count and fixed unmetered framework/prologue/epilogue/cleanup work. The spec
  rejects unsupported kinds/counts at admission. The owner-selected rule permits
  only single Ed25519 as a forced Keep; unsupported forced authenticators,
  including fee-payer Ed25519, must instead be authenticated forced Discards.
  Ordinary fee-payer Ed25519 has an owner-selected 3A diagnostic allowance
  (256,607,178 PGU) once per transaction, not a per-signature charge. The
  single Ed25519 kind includes both legacy TransactionAuthenticator::Ed25519
  and SingleSender containing AccountAuthenticator::Ed25519. FeePayer requires
  Ed25519 sender and payer and empty secondary-address and signer vectors.
  All other shapes are rejected for ordinary Keeps and become authenticated
  policy Discards when forced, not necessarily Aptos VM Discard statuses. The
  guest must authenticate queue bytes and prove the policy-discard reason. Native fee-payer verification may check the sender
  twice before verifying the payer; 3A reflects up to three verification
  attempts but is not a benchmark-proven bound. In pinned Aptos revision
  `e33e3c1`, `types/src/transaction/authenticator.rs:171-175,241,765-771`
  show the legacy and SingleSender Ed25519 signature paths, while lines 183-218
  show the fee-payer retry. Shape classification does not verify signatures.
  AA authenticators are excluded until separately qualified.
* `signed_bytes` is the byte length of each complete canonical BCS signed
  transaction, authenticators included. For a forced malformed item use its
  exact authenticated queue bytes even if no signer can be authenticated. It
  is not raw transaction size without authenticators or a witness-supplied
  counter. Vector framing is separate batch overhead. All products, sums, conversions and rounding are checked.
* `execution_gas` and `io_gas` are the separately reported external-unit
  components of the FeeStatement from the Kept transaction's own execution,
  under the pinned schedule and VM rules. Require a valid, unambiguous statement
  and output/transaction correspondence; missing or malformed statements do not
  become zero. The components may not sum to total `gas_used` because of
  rounding and storage fees. Storage charges and refunds are octas, not gas;
  excluding them from this formula does not establish that storage work is free.
  The coefficients are unqualified upper-bound hypotheses.

Before ordinary transactions, the sequencer consumes a FIFO forced prefix.
For zero-based entries, the vault computes `due_at_anchor` from stored enqueue
heights as the count whose enqueue block plus delay is at most the anchor; it
does not trust a guest-asserted cutoff. With current cursor `from`, the minimum is
`m = min(K, max(0, due_at_anchor - from))`. The cursor advances from `from` to
`to`, consuming entries `from..to-1`, with `m <= to - from <= K`. Early entries
are allowed only if their enqueue block is at most the anchor; post-anchor
entries are excluded. `acc[j]` is the accumulator after j enqueues; the proof
commits `acc[to]`, which the vault compares with its stored accumulator.
The vault checks `from` against its current cursor, the anchor against its last
accepted anchor, `anchor_block < current_block` and `current_block -
anchor_block <= N`, and the accumulator against its stored value. The anchored cutoff
includes all entries enqueued in blocks at or before the anchor; within-block
ordering follows queue index. An item is overdue only when `current >
enqueue_block + delay + N + grace` (strictly greater). The guest commits these
proof-bound values; it cannot independently check live L1 freshness or the
vault's current state. This queue design is not implemented or qualified.
The sequencer executes natively before sealing, and admits ordinary transactions
only while the same checked sum including the final canonical witness fits.
The guest recomputes that one sum and enforces the forced prefix: no skipping,
duplicate or reordering. Due items beyond K remain queued. The post-work
guest check is a **validity condition, not a pre-work DoS defence**. The
sequencer and guest check the selected structural caps up front: max signed
tx bytes, max tx count and max batch witness bytes. Honest-prover pre-proof
input caps remain important; the current guest `read_vec` allocates before its
length check. The owner has deferred a new bounded reader. Additional caps or
schedule changes needed for the inequality must be qualified explicitly; the
three selected checks alone have not been shown sufficient.

## Outcomes and forced progress

The ordinary sequencer excludes Discard outcomes before sealing; the guest
rejects a sealed ordinary transaction that Discards. A kept success, abort or
Aptos OUT_OF_GAS follows the pinned ordinary VM/fee/sequence semantics. Do not
rewrite an outcome after the fact to satisfy the proving budget. A sealed batch
whose checked cost exceeds the budget is invalid; a sequencer may close its
candidate before sealing. Arithmetic overflow fails closed, not via silent
saturation or a synthetic Keep OOG.

A forced item that Discards is a separate proof-bound consumed-item outcome in
the same sum, charged `D_discard + B * signed_bytes`. The guest must re-verify
the discard reason and exact authenticated queue bytes; the
queue cursor advances and the L2 state root remains unchanged. A forced Keep,
including abort or OOG, retains ordinary L2 fee/sequence and legitimate writes.
An invalid batch or host failure consumes nothing. The L1 forced-entry fee pays
for the L1 reservation and never substitutes for L2 gas. This forced path is
owned by the DA/queue workstream and is not yet implemented or qualified here.

The selected liveness condition pins K, the maximum forced items consumed per
batch, and requires the spec-level checked inequality:

```text
F + D_issue(max_deposits)
  + W * max_batch_witness_bytes
  + K * (B * max_forced_tx_bytes + max(D_discard, A_forced_max + C_exec * max_forced_execution_gas + C_io * max_forced_io_gas))
  <= batch_budget
```

Forced signed bytes have their own independently pinned maximum, no greater
than the ordinary maximum; both Keeps and Discards must respect it. User Keeps
must respect the separate ordinary execution and IO component maxima; forced
Keeps must also respect their tighter maxima. These are bounds on external
FeeStatement components, not on the signed transaction's max gas. If a gas
schedule execution limit is proposed in external units, its conversion to
internal units must be verified against the independently pinned scale. No gas
schedule change is made by this draft. K caps consumed forced items; it does
not define which queue entries are due or prove the FIFO prefix is available.

`A_forced_max` ranges only over the policy-pinned forced-Keep authenticator
subset, not the ordinary fee-payer allowance. The policy must guarantee at least
one forced-Keep kind, and the current rule permits only single Ed25519. A forced
unsupported authenticator uses the separate D_discard branch, not a Keep.
D_discard remains unmeasured and does not prove forced-discard liveness.
Generic structural validation permits a single-only inventory and arbitrary
allowance amounts; finalization must separately compare the complete owner-
selected inventory and A/3A amounts against the independently pinned profile.

The pinned deposit cap is at most four. The nonnegative base and per-deposit
cost use checked multiplication and addition; the reservation uses the maximum
permitted count, and is zero if that maximum is zero. The actual issuance path,
record authentication and count still need deterministic enforcement.

`max_forced_execution_gas` and `max_forced_io_gas` are independently justified
upper bounds on the reported components for every admissible forced Keep,
not attacker-supplied values. They are not decoded or charged for a malformed
Discard. Do not infer their sum from a total gas limit: component conversions
round separately. Each bound needs a proof against the pinned meter, including
out-of-gas and rounding; merely pinning numbers does not enforce them. The whole-witness byte cap is applied to the
sealed witness, so no per-item witness attribution is required. The remaining
budget can be used by ordinary accepted transactions. Every forced Discard's
verification must demonstrably fit its reservation. A forced Keep also needs
authenticated queue membership, prefix and cursor work; assign that cost to
the existing F/W/B/A terms, including queue proof bytes when W covers them,
before treating the reservation as sufficient. The inequality, its
integer widths, maximums and overflow handling require an actual cross-layer
implementation and adversarial tests; it is not sufficient to assume queue
admission has done this. The selected forced prefix enters the single sum first;
ordinary items enter only while it fits, and a forced Keep or Discard is counted once.
K must be positive and caps consumed forced items, including Keeps and
Discards; pin its relationship with the total-item cap. The permitted forced
prefix must actually fit all byte, witness and shape caps; this arithmetic alone
does not prove that. Queue byte caps apply to malformed items. D_discard is the
pinned failed-outcome allowance; the two component limits bound the alternative
Keep branch and is not decoded or charged for a malformed Discard.

## Explicit gaps before a bound can be claimed

The following are not proved by the formula or existing samples. Each needs a
pinned cap, a justified coefficient, a gas-schedule fix or an implementation
fix, and native/guest tests:

1. **Witness and state.** Bound witness rows, nested lengths, proof nodes and
   depth, value/key bytes, duplicate and unused openings, root-update count,
   output size and allocation. An A/W/F allocation must cover authentication,
   absent openings, indexes, reads/writes, roots and closure. `W` times byte
   length is not automatically a proof that CPU, memory or per-byte work is
   bounded; demonstrate the bound across all permitted proof shapes.
2. **Authenticators and failed admission.** Fixed A must cover each allowed
   authenticator and count. Ordinary invalid AA/signatures are filtered by the
   sequencer and rejected if sealed, so they are not included in that valid
   batch proof. Failed construction attempts still consume local resources.
   D_discard must conservatively bound full admissible failed validation,
   including late metered AA failure if allowed and proof-bound queue/reason
   verification; measuring a sample or parsing an error code is not a bound. Malformed queue bytes have authenticated
   queue provenance, not an authenticated signer. Admission filtering still
   needs host resource protection.
3. **Unmetered framework work.** Framework prologue and multisig cleanup use
   `UnmeteredGasMeter`; fixed code can process variable authenticated state.
   The intended W allowance covers state rows actually read. Show that any
   loops, repeated reads or derived work are bounded by witness bytes or add an
   explicit cap/fix. Cache-independent fixed costs are not established by a
   single profile measurement.
4. **Publication and upgrades.** Staged bytes read from parent state are in the
   witness, but code generated or modified in an in-batch overlay need not be a
   parent-witness value. Demonstrate that B, the gas coefficients or a structural cap bounds that
   work. Bound module count, sizes, function/handle counts, dependency depth,
   deserialization, compatibility, native checks, metadata and all verifier
   passes. Require full verification with equal finite verifier caps. The
   pinned verifier meter omits passes and is not itself a proof-cycle bound.
   Existing size lookup/deserialization before dependency gas must be capped
   or fixed; do not assume post-execution gas pays before work.
5. **Execution, failure and memory.** Calibrate all enabled bytecodes, native
   input sizes, cryptographic precompiles, vectors/tables, storage, OOG and
   cleanup. Increase underpriced gas parameters in the pinned schedule where
   needed; show oversized precharge/failure cannot escape the cap. Prove a
   guest allocation/peak-memory and proof-shape bound separately; cycles and
   gas alone do not establish it. Stated margin is required for every calibrated
   coefficient, not inferred from one passing sample.
6. **Parity and availability.** Derive signed bytes, witness bytes, both fee-statement gas components,
   roots and outcomes identically in native and guest, independent of host
   cache state. Bind exact queue items and proof/DA inputs. Qualify all allowed
   Keep/Discard, abort/OOG, failure, retry and closure paths; current lab rejects
   Discard and does not implement the forced outcome.

## Evidence and calibration status

Owner-designated provisional diagnostic scenarios are F = 85,535,726 PGU/batch,
A = 85,535,726 PGU once per Kept transaction of the pinned authenticator kind,
not per signer, B = 4,518 PGU/signed byte, W = 119 PGU/witness byte, and
C_exec = 1,237,514 PGU/external execution gas, C_io = 202,106 PGU/external
IO gas, D_issue_base = 85,535,726 PGU, D_issue_per_deposit = 115,000,000 PGU
and budget = 1,500,000,000 PGU. The
proposed verifier cap is 2,048 function definitions per module, to be pinned
in the effective verifier configuration, not enforced by this cost schema.
C_io is a residual from one read/write comparison, not a bound on other IO
paths. F and A each reuse twice the same whole-wrapper baseline, not separate
setup and authentication measurements; B is a mixed-ELF composite secant. These are not
policy defaults or an established bound. The preliminary fanout checks combine
co-varying gas and witness changes with coefficients from different fixtures.
Typed extraction confirms the native sample components; guest parity is still
unqualified. These checks do not establish an
independent loading coefficient, a near-cap result, or failure-path coverage.
No separate loading allowance or gas-schedule change is selected. The owner
also specified provisional K = 2, D_discard = 85,535,726 PGU, witness cap
2,097,152 bytes and four deposits; user byte/exec/IO caps are
65,536/500/2,000, and forced caps are 4,096/100/200. The gas caps refer to
external FeeStatement components, not signed max gas. D_discard is unmeasured,
the caps are unqualified, and these scenarios do not activate a policy or
establish queue progress. The owner-selected authenticator classes and forced
subset still require guest integration and qualification. See
[the diagnostic note](../evidence/proving-work-calibration-draft.md) for the
inputs, arithmetic and limitations.

Historical #187 (`dc51737`) recorded one payment at 33,443,404 RV64 clocks /
40,087,490 PGU and a 100-payment diagnostic batch at 531,749,589 / 517,578,724,
including one kept abort. The endpoint slope is 5,033,395.81 clocks and
4,823,143.78 PGU per added payment in those fixtures. It includes VM, state and
other work and is not a per-transaction bound. #208 (`0744994`) warm CLMM
1/10/100 swap batches reported 39,298,383 / 143,578,427 / 1,190,459,940
clocks and 44,434,888 / 131,033,422 / 1,002,442,519 PGU under unproved warm
assumptions, a different workload and guest, not a settlement proof. See
`PROVING-WORK-INTEGRATION.md` for source links and their limits.

The 61c133a direct-call guest experiments covered arithmetic, vector and SHA3
at N=0/1/10/100/1000/10000 with a production-shaped meter. Their largest
observed whole-guest ratios were 77.8108 clocks and 69.4018 PGU per internal gas
at arithmetic N=0; numerator includes guest setup while denominator includes
only loader/body gas, with a 1,000,000 internal/external scale. These are not
coefficients for C_exec or C_io, proof time, a worst case, or evidence that other paths fit.
See `docs/evidence/proving-work-real-gas-61c133a.md` and its extended note.

Calibrate F, D_issue_base, D_issue_per_deposit, every A, B, W, C_exec, C_io, D_discard, the margin and all required caps only after
production-relevant signed native/guest runs, authenticator shapes, witness
extremes, publish successes/failures, OOG/cleanup and held-out adversarial
workloads are measured. Separately qualify proofs, memory and economic
coverage. Tests must include byte/row/transaction boundaries, overflow,
authenticator rejection, native/guest gas/output/root parity, forced Keep and
Discard outcomes, queue advancement, invalid batch rollback and empty batches.
Until then, leave the spec placeholders and finalization fail-closed.
