<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Component status and integration contracts

Researched 2026-12-10 against `0346544ca7cb00d84a484d9d13fe3896908cdc69`.
The earlier status quotation used `9d3bdd9f`, the implementation baseline;
`0346544c` added the runtime design, not runtime wiring. This document connects
all ten requested status areas to [the plan](PLAN.md), existing source and
testable work packages. Everything marked proposed below remains unimplemented.

## 1. Ten-component traceability

| ID / component | Existing evidence and reuse point | Missing integration / phase | Required completion evidence |
| --- | --- | --- | --- |
| C01 Generic Move VM and SP1 | [Native v3 preparation](../../../tools/v3-integration-native/src/main.rs), [generic guest](../../../proofs/general-move-v3/src/main.rs), [runner](../../../proofs/settlement-aggregator-host/src/bin/recursive-aggregation-runner.rs); real two-child qualification | Shared `prepare_v3`, exact job input export and result import, R1/R5 | Normal API request produces identical native/sparse/RV64 906-byte output under the same pinned ELF |
| C02 L1 vault, settlement and payout | [Aggregate vault](../../../contracts/v3-settlement/src/AggregateNativeAtomicVaultV3.sol), [final evidence](../../evidence/recursive-aggregation-326-local.md): settlement 2721, payout 2722, GRANDPA 3072 | Continuously submit/reconcile accepted ranges and index individual rights, R6/R7 | Real API-driven accepted head and authenticated 40,000-rao claim, with reserve and nullifiers |
| C03 Common node v3 execution | [HTTP `Submit`, `Work`, `Evidence`, `Service::submit`](../../../crates/ranvier-node/src/bin/native_http.rs); legacy coordinator/miner/validator agreement | Versioned v3 payload and same serial path for all roles, R1 | Profile/request/906-byte/outputs agreement; wrong protocol, parent or peer result cannot commit |
| C04 Ledger plus proof-job commit | [Ledger `prepare_from_snapshot`, `commit`](../../../crates/ranvier-node/src/native_ledger.rs); existing atomic state/receipt and optional witness tables | Mandatory request/witness/job/rights in that same transaction, R2 | No executed v3 row without exact proof input/job; every crash boundary all-or-none |
| C05 Deposits and forced queue | [Inbox](../../../contracts/v3-settlement/src/NativePublicationInboxV3.sol), [admission `_validateChildL1`](../../../contracts/v3-settlement/src/AggregateAdmissionV3.sol), [integration context tool](../../../tools/recursive-integration/native_settlement.py) | Historical authenticated view, exact prefix derivation, freshness/sealing, R3/R4 | Multiple mature deposits, forced valid/discard cases and restart: no omission or double consumption |
| C06 Proof manager and aggregation scheduler | [Real CLI](../../../proofs/settlement-aggregator-host/README.md), [artifact validation](../../../proofs/settlement-aggregator-host/src/artifacts.rs), [composer](../../../crates/ranvier-core/src/v3_aggregate.rs) | Persistent queue, owned attempts, standalone verify/import, all-child aggregate dependency, R5/R6 | Finished child reused; partial bundle rejected; stale attempt cannot promote; exact sealed range only |
| C07 L1 submission and deduplication | [Qualification `Chain.send`](../../../tools/recursive-integration/native_settlement.py) signs, records `.submitted.json`, then broadcasts | Durable pre-signing request, exclusive signer lane, ambiguous-send/replacement recovery, R6 | Crashes around signing/send and external nonce use never fabricate success or repeat logical payment |
| C08 Finality follower | [Live capture](../../../qualification/subtensor-grandpa-finality/live_chain.py), [offline bundle verifier](../../../qualification/subtensor-grandpa-finality/verify_bundle.py), [receipt verifier](../../../qualification/subtensor-frontier-receipt/src/lib.rs) | Continuous bounded evidence acquisition, dynamic transaction locators, type-aware verification, R3/R7; public authority/runtime generalization R9 | RPC receipt alone cannot finalize; stored justification + exact receipt/state linkage required |
| C09 Failure/restart recovery | Retained complete bundles and memory-pause precedent; [ledger lifecycle test](../../../crates/ranvier-node/tests/native_ledger.rs) | Startup reconciliation, ownership, orphan adoption, branch cut, backup restore, R2/R5/R6/R7 | Surviving owned process adopted; missing process restarts unfinished stage; finalized rights remain intact |
| C10 User status API and final E2E | Current HTTP receipt means native commit; no v3 lifecycle API | Versioned queued/executed/proven/included/finalized queries and fault harness, R2/R8 | Fresh normal API -> real proof -> native settlement -> finality -> authorized payout, including interrupted run |

These rows are not ten independent implementations. C03/C04 create the only
authoritative input for C06; C05 supplies authenticated L1 inputs; C07/C08 close
the external-effect loop; C09/C10 expose and recover that same durable state.

## 2. Reuse boundaries and corrections from source inspection

### Native execution is not already the v3 guest path

`native_http` currently signs `Submit { key, parent, batch }` and sends a
snapshot through `Work`. `Evidence` compares batch digest, root and output
bytes. The coordinator prepares serially; the miner selects `ParallelOnly` and
the validator serial. `Prepared` returns `witness: None` in the normal ledger
preparation path. Adding a shell command after `Ledger::commit` cannot supply
the missing authenticated v3 context/witness or close the commit-to-job gap.

Proposed v3 peer messages carry protocol/profile/instance identity, canonical
request digest, parent checkpoint/generation, context/envelope and immutable
snapshot reference. The response binds that request and exact public/output
bytes. Use the same shared native preparation function for all three roles.
The guest's sparse replay is separately compared. A peer signature is neither
an SP1 validity proof nor a decentralized consensus claim.

### Artifact files are not yet a job service

The existing runner implements setup, execute-only, compressed-child and
aggregate-Groth16 stages. Setup does not authorize a new guest. The artifact
module structurally binds bundles/sidecars, syncs its `write_new` files, and the
runner SDK-verifies proofs. It does not implement coordinator leases, one-owner
startup, a completed-directory publication marker, or database adoption.

Wrap/reuse these checks in a verification-only job command. Independently sync
all outputs, including SDK-written proof files, and their containing directories
before atomic publication. A zero process exit code is insufficient: for example
`SP1_DUMP` is explicitly rejected because it can return success without proving.
One worker/buffer settings limit fanout; they do not enforce a process-tree RAM,
disk or wall-time quota. Those remain supervisor responsibilities.

### The existing send journal is a qualification guard

`Chain.send` **signs first**, writes hash/raw signed bytes to `.submitted.json`
**before broadcast**, then waits for a receipt. Existing journal/receipt files
cause a refusal to resend. `write_new` uses exclusive file creation but does not
fsync the JSON and parent directory. This is useful historical evidence, not
the proposed pre-signing journal or a power-loss-durable nonce manager.

The runtime must discover pending journal state and reconcile it rather than
require an operator to inspect the receipt. A signer query reporting an advanced
nonce is not proof that this intent succeeded. Require its actual authenticated
effect, or classify an unknown competing transaction.

### Stored GRANDPA can be collected without direct DB export

The older capture documentation describes offline `export-blocks --binary`.
Current `native_chain.py capture` delegates to `live_chain.capture`, which reads
`chain_getBlock` including stored justifications and reconstructs `SignedBlock`
SCALE bytes while the node remains running. Dedicated GRANDPA proof/subscription
RPCs are still absent on this pinned node. RPC is the **transport of proof bytes**;
offline verification against the pinned genesis remains the authority.

The current collector walks back to a suitable stored justification, exports
blocks 1..N, and holds the export in memory. The verifier also expects the full
prefix and fixed genesis set 0. Therefore:

- R3 may cache immutable headers/blocks to avoid repeated RPC downloads, but
  must still satisfy the current verifier's full-prefix input contract.
- Bound scan length, total bytes, block/extrinsic/proof sizes and time. Stream a
  complete capture to staging; incomplete or pruned history means a typed hold.
- A verified incremental checkpoint interface is a separate verifier extension,
  with equivalent historical replay tests; caching a root does not implement it.
- Record evidence age and acquisition lag separately from the chain's actual
  finalization lag. The 512-block storage cadence is not finality latency.

### Current receipt/payout helpers contain fixture restrictions

Both [receipt capture](../../../tools/recursive-integration/verify_finalized_receipts.py)
and [payout capture](../../../tools/recursive-integration/verify_finalized_payout.py)
require EVM `transactionIndex == 0`, exactly three Substrate extrinsics, and the
target at extrinsic index 2. Payout capture additionally requires a one-leaf
outbox and supplies an empty Merkle path. These are qualification-fixture rules,
not constraints imposed by the generic guest or vault.

The independent Rust [Frontier verifier](../../../qualification/subtensor-frontier-receipt/src/lib.rs)
already has a two-EVM-transaction test and accepts explicit indices, but it
restricts the complete block body to known timestamp/shield-announcement/direct
Ethereum calls, legacy chain-42 transactions signed by the pinned dev signer,
and an empty pending shield queue. It is not an arbitrary-public-block verifier.

Required R7 adaptations, not silent removal of checks:

1. Locate the target by exact signed transaction hash in authenticated block
   bytes; derive Substrate/Ethereum indices and verify the Frontier digest and
   receipt mapping. Detect absence, duplicates and unrelated transactions.
2. Construct and verify each selected outbox leaf/path against its accepted
   per-height root; support more than one leaf and each right family.
3. Define a versioned receipt profile. Initially retain supported legacy private
   transaction shapes; a sender must not emit EIP-1559 or another shape before
   that verifier profile is qualified. Unrelated direct transactions and any
   supported new signer/body type need authenticated decoding tests. General
   authority sets, shield/wrapper semantics and public blocks stay R9 gates.
4. Stop equating a whole block's balance difference with one claim's amount.
   Other claims, deposits, fees, donations or beneficiary activity can occur
   between parent/post roots. Verify every relevant supported effect in order
   and reconcile the block; retain exact per-claim event/nullifier binding.
   If a net balance delta cannot be attributed, expose `claim_receipt_finalized`
   with `payout_accounting_pending`, not `paid_finalized`. Complete authentication
   may require a separately qualified transition/replay witness for that runtime.
5. Preserve the contract's reserve inequality. The isolated #326 run achieved
   exact equality; extra native funding may create a provable surplus. Record
   `actual_reserve`, required minimum and surplus explicitly, and block an
   under-reserve state. Never force an unrelated transfer into a claim amount.

For a supported block, bind ordered contract receipts to compute deposit and
paid-counter changes, then check those totals against authenticated parent/post
storage. The required minimum remains `ED + principal - sum(paid_counters)` for
the verified normal/frozen principal selection. A beneficiary's unrelated debit
does not undo a successful claim, and its unrelated credit cannot prove one.
To attribute native effects under the first profile, authenticate the complete
supported body/runtime and reconcile all value-moving effects; hold on an
unexplained native effect. Do not weaken the verifier to make an unsupported
block fit this equation.

The R8 local acceptance profile must name its supported block/signer shapes and
exercise multiple supported transactions/leaves. Unsupported unrelated activity
must hold with an explicit reason; it must not become a claimed successful
generic payment. The historical one-transaction evidence remains unchanged.

## 3. Adapter contracts and ownership

These are proposed interfaces, not existing APIs. Every persisted input includes
schema/profile identity, canonical bytes/digest and provenance. No worker can
select trusted context from request parameters or mark itself finalized.

| Boundary | Input -> result | Durable owner / invalid result |
| --- | --- | --- |
| `V3Executor` | Authenticated parent + context + exact envelope -> sealed `PreparedV3` | Coordinator commit; no canonical writes before peer agreement |
| `ProofWorker` | Job/fence + pinned manifest + budget -> candidate artifact | Coordinator verifies/adopts; stale or partial output cannot complete job |
| `L1Observer` | Profile + recorded cursor -> observations and raw evidence | Separate observed cursor; missing data never means an empty inbox/queue |
| `FinalityVerifier` | Trust anchor + proof bytes + claimed target -> authenticated header/root or typed unsupported/error | Evidence store; no use of RPC latest as a trust anchor |
| `ReceiptVerifier` | Authenticated ancestry + exact signed intent + body/receipt proofs -> checked receipt and locators | Submission journal; unsupported body/type remains blocked |
| `PayoutVerifier` | Checked claim + accepted right + state proofs/reconciled effects -> paid right/accounting report | Rights index; receipt-finalized and paid-finalized are different |
| `Signer` | Persisted request ID + exact preimage -> signature/raw signed bytes | Sign-only; response must match the persisted lane/nonce/intent |

External helpers run with argument vectors, pinned binary/build identities,
bounded files/stdout/time, structured versioned output, and no inherited wallet
or RPC secrets in prover workers. Validate exit status **and** payload schema,
identity and cryptography. Private paths and log strings are not public IDs.

## 4. Startup ownership and restart decision table

SQLite's writer lock serializes SQL transactions; it does not prevent two
coordinators from invoking the signer or starting duplicate expensive workers.
The first local runtime therefore takes OS exclusive locks before opening
admission/signer scheduling: one for the canonical instance directory, plus
host-wide registry locks keyed by `(genesis,vault,instance)` and each signer lane.
All local launches under the operator identity use that fixed registry location;
a cloned directory must not bypass it. Resolve directory identity and record
owner host/boot/start identity. Prover children do not inherit owner-lock handles.
The signer lane key is `(genesis, EVM chain ID, signer address)` regardless of
execution profile: changing a profile must not evade nonce ownership. Acquire
registry/instance locks in a fixed order before opening writer/signer scheduling,
then compare DB/profile identities; reject any mismatch before external effects.
Never hold a long SQLite write transaction as that lock. Lock release after
termination, cloned-directory collisions and surviving-worker reattachment are
R2 acceptance tests; cross-host HA/leases are not provided by this local design.

| Durable state on restart | Required action |
| --- | --- |
| Another live coordinator owns the instance | Refuse a second owner; do not execute/sign/kill the existing process |
| Ingress reserved but no committed transition | Release/revalidate reservation; preserve admission order and idempotency key |
| Committed transition with queued child | Discover it from DB; no separate notification is required |
| Owned proof process survives | Verify boot/PID/start/token and reattach status before any takeover |
| Process gone, partial staging directory | Preserve diagnostics; bounded retry of unfinished stage only |
| Complete artifact, DB not updated | Verify all bytes/proof/job identity; adopt under current ownership/fence |
| Job marked succeeded, artifact missing | Stop dependents; restore/reprove exact job, never silently trust DB status |
| Signing request saved, response absent | Retry/import same sign-only request; reconcile before any new nonce |
| Signed bytes saved, send outcome unknown | Check every recorded attempt; rebroadcast only reconciled same bytes |
| Included receipt, finality pending | Resume read-only evidence capture/verification; no repeated effect |
| Claim receipt final, accounting unresolved | Keep right protected from duplicate relay; report accounting hold |
| Stale anchor or changed L1 head | Reconcile pending signed effects, then explicit checkpoint branch cut |

Pause/drain/abort controls are distinct. Pause retains RAM only and never pauses
L1 deadlines. Drain stops new intake and completes or deliberately pauses owned
stages. Abort loses the unfinished proof calculation, not its immutable inputs
or finished siblings. After coordinator loss, surviving workers must not gain
new authority merely because their lease has expired.

## 5. API projections and acceptance evidence

Expose a stable transaction identity with append-only execution attempts. Each
response includes `profile_id`, `generation`, `revision`, phase, reason code,
root/height where applicable, and proof/L1/evidence references. Include
`observed_at`/`verified_at` and the L1 block hash, not an ambiguous success flag.
Re-execution after supersession adds an attempt; it never rewrites history.

Durable ingress returns HTTP 202 and a query location. An idempotency key with
different signed bytes is 409; malformed/unsupported input fails before durable
acceptance; bounded overload is retryable 429/503. `GET /health` indicates the
service loop is alive; readiness reports individual capabilities (accept,
execute, prove, sign, verify finality), because a paused prover must not hide
already available transaction/claim queries. Private loopback restrictions and
authenticated admin/relay controls remain in force.

Useful typed reasons include `peer_unavailable`, `profile_mismatch`,
`input_prefix_incomplete`, `resource_floor`, `owner_conflict`, `anchor_expired`,
`finality_pending`, `history_pruned`, `unsupported_authority_change`,
`unsupported_receipt_profile`, `nonce_conflict`, `artifact_corrupt` and
`payout_accounting_pending`. Persist cause and retries; do not infer them from logs.

Each C01..C10 completion record names implementation commit, tests/command,
profile and pins, artifact/evidence hashes, trust tier, and remaining limits.
Use existing ledger witness/lifecycle tests, host artifact tests and finalized
receipt/payout tests as starting points, not evidence the new runtime already
passes. Add R8 fixtures for same-block multiple transactions/claims, nonzero
transaction indices, multi-leaf outboxes, delayed/pruned finality evidence,
coordinator collision, disk-full writes and restore with pending signed intents.
Label mocked orchestration faults separately from real proof/native/finality runs.
