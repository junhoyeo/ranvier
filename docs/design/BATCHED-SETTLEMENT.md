<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Batched settlement proving — design

> **Status: proposal, partially implemented as a value-free prototype.** On main: the host batch module `crates/ranvier-aptos-executor/src/wire/chain184_batch.rs`, the measurement guest `proofs/chain184-batch-draft/` and the runners in `qualification/chain184-batch/` (PR #187, merged 2026-12-05). Not implemented: a batch statement in the frozen 873-byte publication-v2 format, a batch proof, vault acceptance of a batch, multi-payer or multi-withdrawal ranges, and recursive aggregation. Last verified against commit `63def1e` (2026-12-06).

**In short.** This document asks whether one SP1 proof can cover a range of sequencer blocks instead of one small window, and what the statement, failure rules, witness and vault checks would look like. The proposal keeps every frozen byte format and reinterprets the statement fields for a range. A local prototype shows the fixed cost amortizing: on base `1d71844` the measured cost is 5,317,496 RV64 steps per transaction at 100 payments, against 366,943,213 per transaction for the earlier two-transaction window (different guest revisions and fixtures). Those are local executor step counts. No batch has been proven, no prover memory or proof time was measured, and nothing here is accepted by any L1 contract.

**Stale wording, kept for history.** The branches named below have merged: `perf/chain184-guest-cycles` is PR #188 (2026-12-05) and `feat/native-publication-redemption` is PR #185 (2026-12-04). "This branch" means PR #187. The opening 733,886,426-step figure is the baseline from before #188; the current single-window numbers are in [STATUS.md](../STATUS.md).

**Decision proposal, not a deployed protocol.** Batched settlement proves a
range of sequencer blocks in one SP1 proof and lets the L1 vault verifier accept
it as one statement. This document fixes the statement shape, failure
semantics, witness format, vault continuity, interval trade-off, and the later
recursive-aggregation option. It designs around the current byte-frozen
publication-v2 formats: the guest-cycle-reduction work on
`perf/chain184-guest-cycles` keeps the 873-byte public values, the
witness/envelope/context formats, and the
`chain184_sparse_qualification::derive_on_witness` projection semantics
byte-identical while cutting per-transaction cost; batched settlement is the
second lever on top of that and changes none of those formats either.

## Scope and current state

At chain184 the measured payment window costs **733,886,426 SP1 RV64 steps**
for a two-transaction batch (one success, one kept abort) over a 61-opening,
191,026-byte sparse witness. The phase profile of that window is dominated by
per-window fixed cost, not per-transaction cost:

| Phase | Share of steps | Amortizable over a batch |
| --- | ---: | --- |
| Module bounds/load (other) | 15.2% | Yes — one module cache per batch |
| Module bytecode verify | 15.1% | Yes |
| Gas schedule load | 13.0% | Yes — one schedule per VM |
| Module deserialize | 11.9% | Yes |
| State proof hashing | 9.6% | Partially — shared rows verified once |
| Module cache drop | 6.7% | Yes |
| Move interpreter | 13.3% | No — per transaction |
| Signature (ed25519) | 1.2% | No — per transaction |

Fifteen `execute_view_function` calls (8 before, 7 after the pair, each with a
fresh `AptosVM`) account for the balance/supply/payment_state/alpha_supply
view-caller shares (23.1%, 22.5%, 12.0%, 9.6% inclusive). Direct storage reads
replace those view calls on `perf/chain184-guest-cycles`; batching removes the
remaining fixed cost from the per-transaction average by loading modules, the
gas schedule, and the framework once per **range** instead of once per window.

## Two-tier settlement model

- **Confirmed.** The sequencer executes every admitted transaction immediately
  (native sequential execution, seconds). Confirmed state is sequencer trust:
  users of the private chain accept it for everything except L1 payouts. No
  proof, no L1 interaction.
- **Finalized.** Every batch interval, the ordered transaction stream of a
  **range of blocks h..h+k** is proven in one SP1 proof and submitted to the L1
  vault verifier. The vault advances its accepted head only on a valid proof.
  **Only L1 withdrawals (vault payouts) wait for finalization.** Payments,
  grants, and all other application state are usable at confirmation time.
- **L1 deposits are credited only after GRANDPA finality** on the deposit
  record side, unchanged from the current inbox/publication model. Deposit
  consumption inside a proven range still advances the consumed-deposit cursor
  boundary fields as it does today.

The tiers share one ordered stream: the finalized range must be a prefix of
the confirmed stream, and the sequencer must not reorder or drop a transaction
between confirmation and finalization. The proof's start root is the previous
accepted statement's post root, so any divergence fails the vault's continuity
check instead of being adjudicated on L1.

## Batch statement for a block range h..h+k

One batch = one statement. The existing `Statement` shape
(`crates/ranvier-core/src/tao_statement.rs`, 808 bytes, publication-v2 public values
873 bytes with the publication ID) is kept; the fields change role, not
encoding:

| Field | Single-window meaning today | Batch meaning |
| --- | --- | --- |
| `predecessor` | prior statement digest | prior batch statement digest (unchanged) |
| `height` | window sequence | batch sequence number (one per accepted range) |
| `input_count` | 2 (pinned) | **N** = transactions in the range, bounded by a batch cap |
| `kept_count` | 2 | number of `Keep` statuses in the range (all N; see failure semantics) |
| `ordered_inputs` | SHA3 of the 2-tx envelope | SHA3 of the canonical N-tx batch envelope |
| `outputs` | SHA3 of `bcs(Vec<TransactionOutput>)` | same, over all N outputs |
| `pre_state_root` / `pre_version` | window parent | state root/version at block h (batch start) |
| `post_state_root` / `post_version` | window post | state root/version at block h+k end; `post_version = pre_version + kept_count` |
| `old` / `new` `TaoBoundary` | deposit cursor, supply, issued, fee, escrow counters | boundary at h and at end of h+k |
| `tao_effects`, `alpha_effects` | per-window effect digests | digests over all per-transaction effect rows in the range |
| `outbox_count` / `outbox_root` | empty (pinned) | withdrawal obligations emitted in the range |
| `mode`, `epoch`, `instance`, `vkey`, `proof_system`, `execution_spec`, `fee_policy` | pinned | pinned, byte-identical |

The guest executes the **flat ordered transaction stream** of the range in one
sequential VM session against one sparse witness over `pre_state_root`. Block
boundaries inside the range are not proven as separate VM sessions; only the
range start and end roots are committed. The sequencer's per-block confirmed
roots are local state; the first qualified version does not commit them (see
open questions).

**Ordering and replay protection.** The ordered-input envelope fixes
transaction order exactly as today: per-sender sequence numbers are checked
against the parent sequence (`check_replay_sequence`, already generalized to
an index into the batch), cross-transaction signed order is enforced, and the
envelope digest commits the whole vector. Within one sender the range replays
sequences consecutively; across senders the envelope order is the consensus
order.

**Fee totals.** Per-transaction fees are already recorded per output
(`FeeStatement` extraction, storage principal, fee transfer events). The batch
statement's fee accounting is unchanged: `new.fee_account_transferred =
old.fee_account_transferred + sum(per-tx fee transfers into the holding
account)`, checked by the guest against the holding balance delta over the
range, and per-tx fee rows stay inside the alpha-effects commitment.

**Withdrawals and obligations.** `tao_withdraw::withdraw` events inside the
range produce obligation leaves (`tao_statement::Obligation`, withdrawal kind,
beneficiary from the event, amount). The guest derives the outbox root and
count from the leaves it actually observed and increments
`new.issued_withdrawals` by the summed amount. The vault's conservation check
(`withdrawals <= old.supply + minted`) and the payout side (inclusion proofs
against `outbox_root`) work unchanged. This replaces today's pinned-empty
outbox with the real derivation; the empty case remains the same bytes.

**Deposits consumed.** The deposit cursor (`0x1::tao_deposit::Consumed`) is
read from the authenticated pre-state and re-read after the range; the old/new
boundary count, digest, and cumulative rao are derived, not echoed, and the
vault cross-checks them against its deposit records prefix as today.

## Failed-transaction handling

A failing transaction is **recorded with its fee and never aborts the batch**:

- `TransactionStatus::Keep(ExecutionStatus::Success)` — normal effect row.
- `TransactionStatus::Keep(ExecutionStatus::MoveAbort { location, code })` —
  kept abort: the VM charges gas, advances the ledger version, and emits the
  fee transfer events. The batch records a `PaymentEffect` row with
  `status = 1`, the abort code, `paid = 0`, and before/after application state
  rows that must be equal for the vault/grant/nonce tables (the kept-abort
  write allowlist check). The next transaction executes against the abort's
  post state. This is exactly the current 2-tx fixture semantics, minus the
  pinning of *which* transaction fails and with which code.
- `TransactionStatus::Discard` / `Retry` — **invalid batch.** A discarded
  transaction charges no fee and does not advance the version, so a batch
  containing one cannot satisfy `post_version = pre_version + kept_count` and
  the fee conservation checks. Admission (signature, chain, sequence, gas
  price, expiry, authenticator shape) is the sequencer's pre-validation
  responsibility; a Discard output means the sequencer admitted a transaction
  the VM prologue rejects, which is a protocol bug, not a payment failure.
  The guest fails the whole derivation, the sequencer rebuilds the range
  without that transaction, and nothing reaches L1. Epoch changes and
  feature/gas/clock writes remain rejected as today.

The effect rows keep the per-transaction before/after state pair, so a reader
of the alpha-effects digest can reconstruct which transactions paid, which
aborted and why, and what the vault/grant/nonce state was at each boundary —
no per-window statement needed.

## Witness format for many transactions over shared sparse state

One `WitnessState` over the pre-batch root, exactly the current `WitnessRow`
format (key, value, `SparseMerkleProofExt`, sibling-type preimages), with the
same root/absence authentication and `ensure_no_extra` closure:

- **Shared rows, verified once.** Framework and fixture module bytecode, gas
  schedule, features, clock, chain ID, and every account/module row touched by
  more than one transaction appear once. Module verification, deserialization,
  and gas-schedule loading are paid once per batch, which is the main cycle
  saving beyond the per-window view-call elimination.
- **Per-transaction rows.** The payer's coin store and account resource, the
  vault resource, the grant table item, one **absence opening per fresh nonce**
  (the `used_nonces` table row created by that payment), and the payee's
  balance/store rows. These are small and grow linearly.
- **In-batch read-after-write.** Reads of keys written earlier in the range
  resolve through `CumulativeOverlay` (fall-through to the witness only for
  untouched keys); proofs are only against the pre-batch root. Write-op
  old-value checks in `roots_after` already handle writes to keys written
  earlier in the same batch against the in-memory tree.
- **Capture procedure.** The iterative missing-key discovery loop of
  `chain184_sparse_capture` generalizes unchanged: execute the batch, add
  openings for recorded missing keys, prune unused rows, converge. One pass
  over the whole range, not per window.
- **Bounds.** The current caps are 4096 rows and 8 MiB. Measured with the
  host prototype (one agent → one provider payment stream, shared module rows):
  a 1-payment witness is 60 rows / 189,913 bytes, 10 payments 68 rows /
  196,781 bytes, 100 payments 158 rows / 270,594 bytes — the marginal cost is
  **~1 row and ~765 bytes per payment** (mostly the absence-opening preimage
  for that payment's `used_nonces` row), with the module bytecode dominating
  the fixed 52 present rows. 100 payments sit at 4% of the row cap and 3% of
  the byte cap. Larger ranges and other mixes have not been measured against
  these caps (see open questions).

## One VM and module cache per batch

`AptosExecutor::execute` already runs the whole transaction vector as one
block through `AptosVMBlockExecutorWrapper::execute_block_on_thread_pool`
with one `AptosModuleCacheManager` — the guest module-cache reuse is a
property of running N transactions in one `execute` call, which the current
2-tx window already does. The batch prototype therefore reuses:

- one sparse witness (shared fixed rows),
- one `AptosExecutor` / module cache / gas schedule for the whole range,
- one `CumulativeOverlay` for sequential read-after-write,
- one `roots_after` call producing per-transaction post roots and the final
  root,
- per-transaction observation through direct storage reads of the overlay
  (aligned with the direct-reads direction), replacing per-window view calls.

## How the vault checks continuity (predecessor chaining)

Unchanged from `TaoProofSettlement._admit` / PR #185
(`feat/native-publication-redemption`): for each accepted batch statement the
vault requires, before the pinned-verifier call,

1. `instance`, `vkey`, `proof_system`, `execution_spec`, `fee_policy` match the
   constructor pins (one vkey, one execution spec, one fee policy per
   instance — a batch-size change never changes them);
2. `height == acceptedHeight + 1` (one batch per height step) and
   `predecessor == acceptedHead` (statement-digest chaining);
3. `old` boundary equals `acceptedBoundary` (deposit cursor, supply, issued,
   fee, escrow counters);
4. `preStateRoot == acceptedRoot` and `preVersion == acceptedVersion`
   (canonical VM state chain; the first batch extends the pinned genesis);
5. `postVersion == preVersion + keptCount`;
6. deposit prefix fields match the deposit records at both counts;
7. monotonicity of deposits/issued/fee/escrow counters, escrow not overdrawn,
   and the conservation split: consumed rao = minted supply + refunds, proven
   withdrawals leave supply;
8. outbox count/root consistency (empty root iff zero count).

The proof must verify under the pinned vkey over exactly the 873-byte
publication-v2 public values; the head advances only after the verifier call.
A rejected batch leaves the vault state unchanged; the sequencer may resubmit
the same or a rebuilt range as the next statement (height does not advance on
rejection). Because only the start/end roots are committed, the vault does not
learn per-block roots — continuity is between batch statements, not blocks.

## Measured per-transaction steps (batch-draft guest)

Profiled with the existing `ranvier-cycle-profile` binary (sp1-core-executor
6.10.0 `profiling`, plain execute) on the batch-draft guest ELF, local
fixtures, one mid-batch kept abort in the N=10 and N=100 batches:

| Guest revision | Transactions | Total RV64 steps | Steps per transaction | Witness | Wall (executor) |
| --- | ---: | ---: | ---: | --- | ---: |
| Reference (retained 2-tx window, ELF def686d0) | 2 | 733,886,426 | 366,943,213 | 61 rows / 191,026 B | 18.4 s |
| View observation | 1 | 556,782,569 | 556,782,569 | 60 rows / 189,913 B | 6.4 s |
| View observation | 10 | 2,140,042,448 | 214,004,245 | 68 rows / 196,781 B | 25.2 s |
| View observation | 100 | 17,966,486,324 | 179,664,863 | 158 rows / 270,594 B | 207.7 s |
| Direct reads + warm-up | 1 | 88,426,335 | 88,426,335 | 58 rows / 185,853 B | 1.0 s |
| Direct reads + warm-up + withdrawal | 10 + 1 withdrawal | 211,466,291 | 19,224,208 | 71 rows / 198,607 B | 2.4 s |
| Direct reads + warm-up | 100 | 1,325,818,627 | 13,258,186 | 156 rows / 266,534 B | 15.7 s |
| Direct reads + warm-up + withdrawal | 1 + 1 withdrawal | 102,268,529 | 51,134,265 | 63 rows / 191,739 B | 1.2 s |
| Keccak + bump (base b65cb5a) | 1 | 45,241,308 | 45,241,308 | 58 rows / 185,853 B | 1.597 s |
| Keccak + bump (base b65cb5a) | 10 + 1 withdrawal | 142,519,096 | 12,956,281 | 71 rows / 198,607 B | 4.130 s |
| Keccak + bump (base b65cb5a) | 100 | 1,021,566,207 | 10,215,662 | 156 rows / 266,534 B | 16.914 s |
| Keccak + bump (base b65cb5a) | 1 + 1 withdrawal | 55,813,247 | 27,906,624 | 63 rows / 191,739 B | 0.691 s |
| All nine optimizations (base 79cb786) | 1 | 33,782,791 | 33,782,791 | 58 rows / 185,853 B | 0.509 s |
| All nine optimizations (base 79cb786) | 10 + 1 withdrawal | 86,122,682 | 7,829,335 | 71 rows / 198,607 B | 1.876 s |
| All nine optimizations (base 79cb786) | 100 | 564,511,888 | 5,645,119 | 156 rows / 266,534 B | 14.315 s |
| All nine optimizations (base 79cb786) | 1 + 1 withdrawal | 39,644,410 | 19,822,205 | 63 rows / 191,739 B | 0.629 s |
| Checked signatures + metadata cache (base 1d71844) | 1 | 33,443,816 | 33,443,816 | 59 rows / 186,874 B | 0.455 s |
| Checked signatures + metadata cache (base 1d71844) | 10 + 1 withdrawal | 82,548,156 | 7,504,378 | 71 rows / 198,607 B | 1.431 s |
| Checked signatures + metadata cache (base 1d71844) | 100 | 531,798,910 | 5,317,989 | 157 rows / 267,555 B | 10.795 s |
| Checked signatures + metadata cache (base 1d71844) | 1 + 1 withdrawal | 38,947,670 | 19,473,835 | 63 rows / 191,739 B | 0.650 s |
| Singleton outbox index fix (base 1d71844) | 1 | 33,443,404 | 33,443,404 | 59 rows / 186,874 B | 0.526 s |
| Singleton outbox index fix (base 1d71844) | 10 + 1 withdrawal | 82,543,390 | 7,503,945 | 71 rows / 198,607 B | 1.685 s |
| Singleton outbox index fix (base 1d71844) | 100 | 531,749,589 | 5,317,496 | 157 rows / 267,555 B | 11.375 s |
| Singleton outbox index fix (base 1d71844) | 1 + 1 withdrawal | 38,946,584 | 19,473,292 | 63 rows / 191,739 B | 0.602 s |

The singleton-outbox fix changes the withdrawal obligation index from its
transaction ordinal to its outbox position, zero. Its local execute PGU
values are 40,087,490 / 86,998,315 / 517,578,724 / 45,416,236 for the four
rows above, respectively. The corrected guest ELF SHA-256 is
`bbc9f0b66243445ee06a080a40dcc1d6ff9f3cde855aa851d879b79392970752`.
All four host reference replays matched transaction-output bytes and post
roots; guest output digests, post roots and outbox roots matched the host.
Payment-only draft public values are identical to the previous ELF;
withdrawal drafts changed only the outbox root. The integration fixture
verifies an inclusion proof after payments and rejects a second withdrawal.
Earlier withdrawal roots from this prototype used the transaction index and
were not redeemable; they are historical diagnostics, not valid claims.

The earlier checked-signatures + metadata-cache run's normalized SP1 6.10
`report.gas()` values are 40,087,685 / 87,001,382 / 517,613,171 / 45,416,962
PGU for its four historical rows, respectively. It reuses early signature-checked tokens and the
module metadata cache. Its ELF SHA-256 is
`4488324115a86d464b6709ad24acae6aafc8e317e791e7b435f8b8f3ad2ea6a0`.
All four 256-byte draft public values match the prior guest, and their post
roots and output digests match the full-state reference. All four host sparse
replays matched the full output bytes and post roots. The exact N=1 and N=100
profile inputs were 59 and 157 rows, respectively, as listed above; witness
sizes in earlier rows are retained as originally reported and may reflect
different captures. Full fixture hashes and logs are in
`batch-settlement-evidence/final-batch-1d71844/` (machine-local, unpublished evidence; not in this repository). The PGU numbers are local
executor estimates, not proof measurements or proof costs.

The 79cb786 guest includes the SP1 Ed25519 strict-verification patch,
Keccak paths, aligned/unrolled memcmp, BCS fast path, and previous changes.
Its uninstrumented ELF SHA-256 is
`2a064a6569f2fcfe0fc0bac949cc7571c4472893a6b7a73fdd39b0e2cdde17b7`.
The separately instrumented N=100 cursor is 90,151,728 bytes above `_end`
(ELF SHA-256
`710bccdeca3b13eb168f956f4d7155b1f217161e5ffec817facf0c74e425c2d2`).
For all four original witnesses, every draft public byte matches the prior
guest, and the committed post root and output digest match the independent
full-state reference. New-tip host sparse replays also check output bytes and
post roots against that reference. These are local execution measurements,
not proofs or proving benchmarks.

The withdrawal rows divide by the total number of transactions, not just
payments. The Keccak + bump rows use the existing profiler and ELF SHA-256
`a9b875d881aacc59e4adf5c65a0fe4c9536835d6e680c783175a7d004a23b3e0`;
wall time is a local executor observation, not proving time. Earlier rows are
retained for the revisions shown. The 256-byte public values are the
measurement guest's own draft format, **not** the frozen 873-byte
publication-v2 public values and not a change to them.

The SP1 6.10 bump allocator does not free. A separately instrumented ELF
(SHA-256 `b4b74ed756aebd31ef5c02da50492835c238d12e3d3dbb9638303de1827e2fe9`)
read its allocation cursor immediately after committing the public values.
The distance from `_end` was 9,610,017 bytes at 1 payment, 17,503,536 at
10 + withdrawal, 89,808,336 at 100 payments, and 10,463,776 at
1 + withdrawal. These are cursor high-water marks through that point,
including alignment and input allocations; any allocations after the read are
not included. Fitting only the 1- and 100-payment samples gives about 8.80 MB
fixed plus 0.810 MB/payment. Under an **illustrative 1 GiB heap budget**,
that straight-line extrapolation crosses the budget around N=1,315; this is
not a measured failure, a protocol cap, or a capacity guarantee. The allocator
uses a 48-bit address bound, not a 1 GiB heap cap; the actual practical limit
depends on prover memory, transaction mix, witness and execution limits and
must be measured. No proving-memory or proof-time claim follows from the
executor profile.

Linear fits: view observation **total(N) ≈ 381.5M fixed + 175.9M × N** (the
retained 2-tx reference sits on the same line: 381.5M + 2×175.9M ≈
733.3M); direct reads + warm-up **total(N) ≈ 72.0M fixed + 12.5M × N**, and
an appended withdrawal costs ~14M steps — the same order as one payment's
marginal cost (the 10-payment + withdrawal row: 211.5M ≈ 72M + 11 ×
12.5M). Three readings follow:

1. **Batching amortizes the fixed part.** Per-payment cost falls from
   366.9M (per-window) to 214.0M at N=10 (1.7×) and 179.7M at N=100 (2.0×),
   approaching the 175.9M marginal cost asymptotically. The fixed 381.5M —
   module load/verify/deserialize, gas schedule, shared-row witness
   verification — is paid once per **range** instead of once per window.
2. **The marginal cost was observation, not execution.** The per-boundary
   view-call observation (payment_state, supply ×3, alpha_supply,
   payer/holding balance ≈ 7 fresh `AptosVM` view calls per boundary, ~25M
   steps each) was the bulk of the 175.9M marginal. The direct-reads work on
   `perf/chain184-guest-cycles` replaces those view calls with
   authenticated reads and adds the verified-module warm-up (its
   single-window guest: 733.9M → 227.0M → 102.2M steps).
3. **The levers compose.** Batching + direct reads + warm-up lands at
   **13.25M steps per payment at N=100 — 27.7× below the retained
   per-window cost** — and a 100-payment range totals 1.33B steps, only
   1.8× the two-payment window's 734M. Step counts alone do not establish
   that a batch fits a given prover budget. The binding constraint is not yet
   known: witness size, heap growth, proving resources and sequencer interval
   policy all need qualification.

Post-rebase host replays at all four sizes asserted byte-equal transaction
outputs and post roots against the independent full-state reference, including
the recorded mid-batch abort and withdrawal. For each original profiled
witness, a separate profiler run checked that the guest's committed post root
and SHA3 output digest match that reference. This does not compare the entire
256-byte public value byte-for-byte. The host suite passed with Rust 1.97.1
and the 10-payment + withdrawal fixture; tests requiring unavailable external
corpora remained ignored. Proving wall-clock time per range and L1 submission
cadence remain to be measured with a real prover run; do not extrapolate them
from the executor profile.

## Batch interval trade-off

| Interval | Proofs per day (at 2 s/block, 1 tx/block) | Withdrawal finality latency | Fixed proof cost share | Witness per proof |
| --- | ---: | ---: | ---: | --- |
| 1 block | 43,200 | ~interval + proving time | 100% each | smallest |
| 10 blocks | 4,320 | ~10 blocks + proving | ~1/10 per tx | small |
| 100 blocks | 432 | ~100 blocks + proving | ~1/100 per tx | 157 rows in the final local fixture |
| 1,000 blocks | 43.2 | depends on block time + proving | ~1/1000 per tx | not measured |

The interval is a product decision on one axis: **withdrawal payout latency
versus prover invocations and per-transaction proof cost.** Deposits are
GRANDPA-gated and independent of the interval. Confirmed-tier users never wait
for the interval. The first qualified version should pick the largest interval
whose withdrawal latency the product accepts (owner direction: only L1
withdrawals wait), then revisit after the measured table above: with the
view-call observation still in place the marginal cost is ~176M steps per
payment, so the range length that fits one practical proof is bounded by that
number, not by the interval; once the direct-reads guest lands, re-measure and
re-derive the cap. Proving wall-clock time per range and the L1 submission
cadence are to be measured; do not assert them from the executor profile.

**Update (checked at `63def1e`).** The direct-reads guest has since merged
(PR #188), and the measured table above includes the re-measured rows:
5,317,496 steps per transaction at N=100 on base `1d71844`. The ~176M figure in
the paragraph above describes the earlier view-observation guest. The range
cap has not been re-derived from the newer rows in this document.

## Optional recursive aggregation (later)

Two-phase option once single-range proving is measured:

1. **Range proofs.** Each batch range proven separately as above (flat range,
   one statement each), each accepted by the vault directly. This works alone
   and is the first milestone.
2. **Aggregation guest.** A second-level SP1 guest verifies SP1 proofs inside
   its own program (SP1 Groth16 verifier in-guest, `sp1-lib` verifier
   interface) and commits a chain of verified statement digests into one
   aggregated statement. The vault keeps the same continuity checks over the
   aggregated head; per-range statements become internal.

Aggregation trades prover-parallelism for guest cycles (in-guest pairing
checks are expensive), removes per-range L1 submissions, and adds a second
guest to qualify. It is explicitly **out of scope** until the flat-range
per-transaction steps are measured and the interval trade-off shows the
submission cadence is the binding constraint. A middle option — commit per-
block post roots into the range statement so confirmed-tier roots can be
cross-checked — is an open question, not a dependency.

## Prototype scope (merged in PR #187)

Native-first, host-side, value-free:

- `chain184_batch.rs` wire module: generalized N-transaction batch execution
  over one `WitnessState` with one `AptosExecutor`, per-transaction status,
  fees, and effect rows, kept-abort recorded mid-batch, discard rejected.
- A fixture generator producing a parent with a large-budget capability and
  N signed payments including a deliberate mid-batch abort.
- Sparse witness capture for the N-tx batch and equivalence tests: batch
  execution over the sparse witness must match full-state execution outputs
  and post roots byte-for-byte, including around the failing transaction.
- A batch-capable guest ELF and per-transaction step measurements at batch
  sizes 1, 10, and 100 (reported separately with the measured table).

**Measured (host, local evidence only):** all three sizes pass with
byte-equal outputs and post roots against the independent full-state
reference; the N=10 and N=100 fixtures carry one kept abort (code 204,
mid-batch) that is recorded with a nonzero fee and a zero-payment effect row
while every later payment still succeeds. The 4 in-crate unit tests and the
env-gated integration test pass. The cycle measurements in the table above come from the
batch-draft guest ELF on the existing `ranvier-cycle-profile` binary.

Nothing here is proof-eligible, an accepted head, or L1 authority; the
statement formats are pinned and every constant is local-only.

## Open questions

1. **Per-block roots.** The flat range commits only start/end roots. Should
   the statement also commit a digest chain of per-block post roots so the
   confirmed tier's roots are checkable against the finalized range? Costs
   guest hashing per block; buys cross-tier auditability.
2. **Discard policy.** Sequencer pre-validation must guarantee no Discard
   output. Is a stronger admission checklist (gas price floor, expiry window,
   authenticator shape) needed, or is the rebuild-on-discard path acceptable
   as a never-hit invariant?
3. **Witness caps.** 4096 rows / 8 MiB bound the range size. Measured
   per-payment rows decide whether the cap needs a format-bumped witness
   (a new `WitnessRow` version, not a reinterpretation) for larger ranges.
4. **Nonce observation.** The fixture `payment_state` view pins nonces 0/1
   (`is_nonce_used` with fixed arguments). Generalized per-transaction state
   rows need a nonce-general observation path — direct storage reads of the
   `used_nonces` table row for each consumed nonce (the direction already
   taken for the sparse guest), not a new pinned view.
5. **Capability expiry over a long range.** Expiry binding today compares the
   parent clock to the publication timestamp. A multi-block range spans more
   wall-clock time; the check must hold at the range end (or per use), and the
   clock write rejection stays.
6. **Multi-payer batches.** The profile pins one agent/sponsor/provider set.
   Real batches interleave many payers; the pins generalize to per-transaction
   derivation from the envelope, but the effect-row format and fee
   conservation checks need the multi-payer case tested.
7. **Outbox non-empty.** The prototype now derives a non-empty outbox end
   to end: one appended withdrawal produces its obligation leaf (canonical
   request digest and intent, bound to the statement context), the outbox
   root, and the exact supply decrease, all asserted against the full-state
   reference. What remains is the L1 payout-side test (inclusion proof
   redemption against `NativePublicationRedemption`) and multi-withdrawal
   ordering; this first version admits exactly one withdrawal as the final
   transaction of the range.
8. **Deposit consumption in-range.** Deposits are credited after GRANDPA
   finality on L1, but consumed-deposit transactions change supply and the
   cursor inside a range. Mixing system deposit-consumption entries with user
   payments in one ordered stream needs its own admission and effect rows.
9. **Aggregation trigger.** What measured threshold (submission cadence,
   prover utilization, or per-proof fixed cost) justifies the recursive
   aggregation guest?
10. **Batch cap as a product setting.** The interval and the maximum range
    length are instance policy. They change fee policy identity or execution
    spec identity if they change guest behavior; otherwise they are
    sequencer-side configuration visible only through statement heights.
