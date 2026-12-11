<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Ranvier v3 continuous runtime: implementation plan

**Status: proposed design, not implemented runtime wiring.** Written 2026-12-10
against implementation baseline `9d3bdd9f347f2e50c3a7c8c7a081cd0032483c56`,
then rechecked against design commit `0346544c`, on PR #327's branch.
The real private-chain proof/settlement path is implemented and qualified;
normal node ingress is not yet connected to it. This document does not authorize
public funding, change proof keys, change deployed contracts, or merge a PR.

The first deliverable is a restartable, single-machine, private-chain runtime.
A normal signed transaction and real L1 deposit must reach proven execution,
aggregate acceptance and independently authenticated settlement through the
normal node API, with no operator-created witness/context files between stages.
A withdrawal must become a downloadable claim package and, when an explicitly
authorized relayer is configured, an independently verified native payout.

Companions: [ten-component status and adapter contracts](COMPONENTS.md),
[database sketch](schema.sql), [reference evidence](REFERENCES.md),
[current cryptographic evidence](../../evidence/recursive-aggregation-326-local.md).
The SQL is an executable design sketch, not a production migration.
Run `python3 docs/design/runtime-v3/check_schema.py` to validate its relational
constraints, a fenced update, transaction rollback and reopen behavior. This
does not test the future runtime, process-crash recovery or cryptographic checks.

## 1. Current baseline and gaps

| Component | Implemented at the baseline | Runtime work still needed |
| --- | --- | --- |
| Native coordinator/miner/validator | Signed loopback transport, local execution agreement, durable SQLite commit | Versioned v3 request/response, exact profile/context agreement, serial execution for every role |
| Native ledger | Parent/root/version checks, state/windows/head in one SQLite transaction; optional witness storage | Actual v3 preparation; mandatory proof inputs; atomic proof-job insertion; recoverable historical state |
| Generic v3 VM | One profile-pinned serial Move guest; authenticated sparse execution, fees/escrow/deposits/forced inputs/outbox | Reuse the same native preparation path inside normal node execution |
| Proof host | Genuine compressed children, recursive Groth16, SDK verification, source-pinned ELF/VK | Job protocol, verification-only import, atomic artifact publication, supervisor recovery |
| L1 admission | Concrete aggregate vault, per-child DA/inbox/queue checks, native payout | Durable runtime observer, context builder, signer lane and receipt reconciliation |
| Finality | Offline GRANDPA + Frontier receipt + storage-proof verification on pinned private chain | Incremental runtime integration, bounded evidence acquisition, public-chain authority/runtime support |
| Recovery | Completed proof bundles retained; one operational memory-pause recovery demonstrated | Supported database-driven restart, fencing, artifact adoption, nonce reconciliation |

The [C01-C10 traceability matrix](COMPONENTS.md#1-ten-component-traceability)
maps each user-reported component to existing code, missing adapter, phase and
completion evidence. In particular, proof/finality tools are qualified for their
documented fixture shapes, not automatically for arbitrary runtime traffic.

Important code facts:

- [`native_ledger::prepare_from_snapshot`](../../../crates/ranvier-node/src/native_ledger.rs)
  currently executes legacy/chain184 paths and returns `witness: None`. Existing
  witness checksums detect corruption; they do not authenticate a v3 profile.
- [`native_http`](../../../crates/ranvier-node/src/bin/native_http.rs) currently
  chooses `ParallelOnly` for the miner and serial for the validator; its config
  requires at least two workers. The v3 runtime must instead pin serial mode for
  coordinator, miner and validator. This is a protocol-versioned path change.
- [`v3-integration-native`](../../../tools/v3-integration-native/src/main.rs)
  already records native state reads, exports a sparse witness, replays the
  exact v3 request, compares outputs and checks the resulting JMT root. Extract
  that procedure into a library; do not duplicate the VM semantics in a service.
- The existing public-value formats remain 906 bytes per child and 1041 bytes
  per aggregate. The one generic guest and existing aggregate verification
  rules remain authoritative. A runtime configuration cannot authorize a new ELF.
- The completed run used real SP1 proofs, aggregate acceptance at L1 block 2721,
  40,000-rao payout at 2722, and independent stored GRANDPA at 3072. It did not
  use the ordinary node API to autonomously schedule this entire lifecycle.

## 2. Scope, completion labels and decisions

Use these labels in PRs, APIs and reports; none implies the next one:

1. **Runtime implemented:** the interfaces/state machines exist and deterministic
   tests pass. Mock backends are test-only evidence.
2. **Private runtime fully wired:** normal API -> real v3 execution -> real SP1
   -> real private native Subtensor -> verified finality works; restart and
   duplicate-submission gates in section 16 pass.
3. **Public-network compatible:** verified network genesis, authority transitions,
   runtime/Frontier version handling, transport/key custody and deployment rules
   have separate qualification.
4. **Public funded deployment ready:** protocol policies, native-runtime
   compatibility guarantees, audit and operational approval also pass. This
   plan does not claim that status.

Decisions for the first implementation:

- One logical coordinator owns canonical execution and the database. HTTP,
  sequencing, scheduling, submission and finality are modules of that runtime;
  they are not separate independently authoritative databases.
- Existing SQLite WAL/FULL durability is retained. No Redis, Kafka, PostgreSQL
  or network object-store dependency is introduced for this milestone.
- SP1 runs in an isolated subprocess with a versioned job contract. It has no
  signing key and no permission to advance ledger heads.
- One frozen settlement window is in flight per instance. It contains between
  1 and the smaller of the measured operational cap and protocol cap 64 children.
  A normal one-child aggregate is allowed; two is a qualification test, not a
  protocol minimum. No empty filler child is introduced.
- The first runtime waits for authenticated settlement finality before executing
  the next window. It may accept bounded durable ingress meanwhile. This costs
  throughput and local-execution latency; later pipelining is a separate phase.
- Native execution is sequential. Child proving may be parallel after the
  sequential input/witness chain has been sealed, if measured resource caps fit.
  Start with one local proof process; do not multiply the observed 40+ GiB peaks.
- State/profile/genesis/contract identities are immutable per instance. Resource
  budgets are explicit persisted operator settings, not environment feature flags.
- All result statuses distinguish proposal, native execution, real proof,
  L1 inclusion, authenticated finality, and finalized payout.

## 3. Architecture and ownership

```mermaid
flowchart TD
  U[Signed user transactions] --> A[Normal node API / durable ingress]
  L[Subtensor headers, receipts, storage proofs] --> O[L1 observer and finality verifier]
  O --> C[Context + envelope builder]
  A --> C
  C --> E[Shared serial v3 executor / witness capture]
  E --> P[Coordinator + miner + validator agreement]
  P --> D[(SQLite: state + sealed input + proof job)]
  D --> S[Durable scheduler]
  S --> W[Isolated SP1 child / aggregate process]
  W --> V[Artifact verification and atomic publication]
  V --> D
  D --> T[Single signer lane / persistent transaction journal]
  T --> L
  O --> F[Finalized head and withdrawal index]
  F --> A
  F --> Q[Claim package / authorized claim relayer]
  Q --> T
```

This graph describes logical modules, not mandatory microservices. Initial
entrypoint proposal: `ranvier-node rollup serve --config ... --db ...` in an
`aptos-backend` build; it starts the existing HTTP role machinery plus the
coordinator-owned modules. Existing legacy commands remain explicitly legacy;
absence of the v3 backend must reject a v3 request, not switch execution engines.
Miner/validator roles execute the exact same v3 bundle and never write canonical
state or submit L1 transactions. Worker result acceptance is decided by the
coordinator, even if a miner also provides proving capacity in a future deployment.

Proposed file ownership:

| Location (new unless noted) | Responsibility |
| --- | --- |
| `crates/ranvier-aptos-executor/src/v3_prepare.rs` | Full-state recording, sparse replay, sealed `PreparedV3`; host-side only |
| `crates/ranvier-node/src/rollup/{config,types,store}.rs` | Immutable pins, schema, transactional repository and head rules |
| `.../rollup/{ingress,context,sequencer}.rs` | User intent ordering, authenticated L1 selection, window sealing |
| `.../rollup/{scheduler,artifacts,supervisor}.rs` | Jobs, attempt fencing, subprocess resource containment and artifact adoption |
| `.../rollup/{l1_observer,submitter,finality,withdrawals}.rs` | L1 evidence, signing journal, inclusion/finality, claim packages |
| `crates/ranvier-node/src/bin/native_http.rs` (existing) | Versioned v3 transport, status/read endpoints and role agreement |
| `proofs/settlement-aggregator-host` (existing) | Child/aggregate prove + standalone verify/import job commands |
| `qualification/runtime-v3/` | API-driven real proof/recovery acceptance harness; test orchestration only |

Dependency direction: protocol codecs -> shared executor -> node orchestration.
The SP1 SDK stays in its existing standalone host, avoiding a full prover in the
HTTP binary. A v3 output can only be constructed from verified execution; private
fields/type constructors prevent a network peer from injecting arbitrary state
writes or an unchecked witness into a commit.

## 4. Identities and typed interfaces

A versioned `ChainProfileV3` pins:

- Substrate genesis hash, EVM chain ID, runtime Wasm hash/qualification ID;
- vault/queue/inbox/composer/verifier addresses and code identities, instance;
- v3 genesis root/version and complete native execution profile bytes/digest;
- full execution-spec hash, commitment, exit-policy hash and framework hashes;
- child ELF SHA-256, child syscall VK words, child L1 key, aggregate ELF/key;
- SP1 SDK/circuit/artifact-schema versions and source/build provenance.

The runtime policy revision also pins deterministic selection: consume exactly
`min(max(dueAt(anchor) - forced_cursor, 0), K)` forced entries per child. Current
L1 admission permits extra anchored, not-yet-due entries up to K; the initial
runtime chooses no extras. This is a scheduling rule within the current protocol,
not a new guest authorization. Include selection vectors in R0.

Do not conflate the native Move `u8` chain ID with the 256-bit EVM chain ID,
Substrate block hashes with Frontier Ethereum hashes, or child syscall VK words
with the L1 `bytes32()` key. Startup recomputes derived identities and compares
contract-observed values using authenticated state. A config file is not an
alternative authorization source for the guest or contract.

Proposed internal contracts (pseudocode, not implemented APIs):

```rust
prepare_v3(parent: PinnedV3Snapshot, context: AuthenticatedContext,
           envelope: CanonicalEnvelope, profile: QualifiedProfile)
    -> Result<PreparedV3>;
commit_v3(expected_generation: u64, expected_parent: TransitionId,
          prepared: PreparedV3) -> Result<ExecutedReceipt>;
claim_job(worker: WorkerIdentity, budget: ResourceBudget) -> Option<JobLease>;
complete_job(lease: JobLease, artifact: CandidateArtifact) -> Result<VerifiedJob>;
reconcile_l1(intent: IntentId, observation: AuthenticatedL1View)
    -> Result<SubmissionState>;
promote_finality(evidence: VerifiedSettlementEvidence) -> Result<FinalizedHead>;
```

`PreparedV3` seals the profile/instance, canonical generation, parent snapshot,
`ContextV3`, exact envelope/witness/request bytes, outputs, changes, 906 public
bytes and obligation leaves. Native recording uses the same v3 execution path;
sparse replay checks all outputs and root/version/accounting effects before
commit. Peers attest to the request digest and exact output/public bytes, not
only the next root. The existing signed transport domain must include protocol
version, instance and profile identity.

Content identities use existing canonical BCS/wire encoders and a versioned,
length-framed hash domain. Define vectors before implementation. For example:

- `tx_id = SHA256(domain || framed(signed_transaction_bytes))`;
- `transition_id = SHA256(exact_906_bytes)` (existing protocol digest);
- `job_id = SHA256(domain || profile || request_digest || expected_public_digest
  || child_ELF/VK || circuit/schema_version)`;
- `aggregate_job_id` binds aggregate ELF/VK, ordered verified child artifact IDs,
  ordered 906-byte statements and independently composed 1041 bytes;
- `submission_intent_id` binds chain genesis, vault/instance, operation kind,
  range/leaf identity, calldata and value. Attempt nonce/fee details are separate.

A new prover build is recorded as provenance; it may reuse a compatible proof
only after the currently pinned verifier accepts it. A changed guest/profile,
statement, witness or parent makes a different job. Filenames and DB status
strings alone never make an artifact valid.

## 5. Durable schema and commit protocol

[The SQL sketch](schema.sql) covers profile, runtime heads, L1 evidence/views,
ingress, windows, transitions, state/history, input ownership, proof jobs and
attempts, artifacts, submission intents/attempts and withdrawal obligations.

Implementation requirements beyond SQL constraints:

- Use `PRAGMA journal_mode=WAL`, `synchronous=FULL`, `foreign_keys=ON`; a bounded
  busy timeout; short `BEGIN IMMEDIATE` writes. Never hold a DB transaction
  while executing the VM, proving, doing RPC, or waiting for a signer.
  Assert the effective PRAGMA values on every writer connection. WAL `NORMAL`
  may lose a recent commit on power loss and is unsuitable for the intent DB.
  On macOS record/qualify `fullfsync` and actual filesystem/device flush behavior;
  a process-kill test does not establish physical power-loss durability.
- SQLite integers are signed 64-bit. Storage heights/sequences are checked
  against that representable range; refuse exhaustion rather than truncate a
  protocol `u64`. Store u128/u256 money/counters as fixed-width canonical BLOBs,
  never floating point or signed SQL arithmetic. APIs use decimal strings.
- `active_generation` selects the current speculative branch; finalized rows
  and old generations are retained. Head promotion validates ancestry in code.
- Unique identities include instance/generation where appropriate. An identical
  signed user transaction has one ingress identity, but may have execution
  attempts in multiple superseded generations. There must not be two active
  memberships for the same transaction.
- Persist complete proof input in SQLite initially (bounded witness/BCS bytes).
  Large proof artifacts live in a content-addressed directory owned by the
  runtime. A future object store uses the same integrity/commit protocol.

Commit sequence:

1. Load an authenticated parent and immutable context/view; build the candidate
   outside the write lock. Rejected/discarded normal user input is not committed.
2. Record reads, derive witness, run sparse replay, compare all effects. Derive
   post-root, version, counters, outbox and exact public bytes.
3. Obtain required miner/validator agreement under the same pinned serial path.
4. Begin the write transaction; check generation/parent and idempotency key.
5. Write state deltas, transition, input membership, receipt, witness/request,
   withdrawal leaves, and one `child` job in `queued` state. CAS `executed_head`.
6. Commit, then acknowledge `executed_local`. A durable `queued` acknowledgement
   may precede execution, but must not pretend it is an execution receipt.

On idempotent retry, return the existing transaction/receipt and current status.
Same request key with different bytes is a conflict. If the write transaction
fails, none of the state/window/job changes becomes visible.

Historical state is necessary: retain the finalized state snapshot and all
forward/reverse deltas for the active unpublished window, plus witness inputs
and outbox/exit records for accepted history. Restore/rebuild validates the JMT
root/version. Pruning cannot delete unfinished proof inputs, claim packages,
retained rights or the snapshot needed to service a frozen-root exit.

Two repository transactions define the canonical branch boundary:

- `promote_finalized_prefix`: verify evidence outside the write lock; prepare
  and sync a snapshot manifest binding source generation, height, digest, root,
  version, boundary and retained-liability digest. Under a head/generation CAS,
  record that checkpoint, mark the covered transitions `finalized`, promote
  accepted outbox rights and update `runtime.finalized_checkpoint`/finalized
  head together. The active state projection can remain at a later tentative
  head; `canonical_state_head` records its exact identity.
- `supersede_from_checkpoint`: reconcile all possibly effective signed intents
  first, then restore and validate checkpoint state outside the lock. Under CAS,
  apply reverse deltas (or atomically select a fully prepared replacement state
  projection), verify its root, mark only transitions above the checkpoint
  `superseded`, deactivate only their user memberships/rights, supersede their
  windows/job bindings/intents, create a new active generation and reset all
  non-final heads and `canonical_state_head` to the checkpoint. Preserve finalized
  memberships, artifacts and liabilities even when their source generation is
  closed. A finalized source generation is not synonymous with an orphan branch.

Both operations commit all DB changes together, including the audit entry. A
complete orphan snapshot can be adopted by verification; it cannot advance a
head by existing on disk. An immutable valid proof may remain reusable while
its superseded generation binding is inactive. Crash tests must cover every
substep and compare state root, four heads, memberships, liabilities, jobs and
signer intents after restart, not just check SQLite integrity.

## 6. State machines and head invariants

Persist states; recover work from them. Do not infer progress from log lines.

**Service lifecycle:**

`starting -> reconciling -> running -> draining -> stopped`

Side states: `paused_operator`, `blocked_resource`, `blocked_finality`,
`blocked_pin_mismatch`, `blocked_overdue`, `frozen`, `fatal_invariant`. Recoverable failures do not
advance canonical heads. A resume command is authenticated and journaled; it
cannot bypass a pin mismatch or a contract's frozen state.

**Ingress:** `queued -> reserved -> executed_local`, or `rejected` with a typed
reason. A superseded execution releases its still-valid signed user intent for
readmission; expiry/nonce/gas checks rerun. Stable `tx_id` survives this change;
execution receipt includes generation, height and tentative/final status.

**Proof job:** `queued -> leased -> running -> verifying -> succeeded`.
Failures: `retry_wait`, `paused`, `failed_permanent`, `superseded`. Lease takeover
increments a fencing token; a late result from an old token cannot mutate the
current job or branch. A valid completed artifact may be explicitly imported
after verification, rather than thrown away solely because its attempt expired.

**Settlement window:** `building -> sealed -> proving -> proof_ready ->
submit_pending -> included -> finalized`. Side paths are `reconcile_required`,
`superseded`, `blocked`. Each window has child jobs; one aggregate job depends on
the exact ordered verified set. This is not a single per-child linear queue:
proofs can finish out of order, but only a contiguous prefix is promotable.
Here the prefix rule advances `proven_head` only. Aggregation waits for every
child in the immutable sealed window; no partial-window submission or implicit
truncation/split is supported by the first implementation.

**L1 intent:** `prepared -> signed_durable -> broadcast_unknown -> included ->
finalized`. Distinguish `reverted`, `orphaned`, `replacement_pending` and
`blocked_nonce_conflict`; a transport timeout is not a revert.

**Withdrawal:** `executed_local -> proven -> claimable_finalized ->
claim_intent_saved -> claim_included -> claim_receipt_finalized -> paid_finalized`.
An external claim may move a claimable right directly to `claim_included` without
a local signing intent, then to `claim_receipt_finalized` and `spent_by_other`
after authenticated payout accounting. Receipt evidence must authenticate the
exact successful contract call/event and right identity, not merely any finalized
receipt. An accepted outbox leaf and its actual native payment have different
finality evidence.
If the claim receipt is authenticated but whole-block accounting cannot yet be
reconciled, persist `claim_receipt_finalized` with `payout_accounting_pending`.
This protects the right from duplicate relay while avoiding a false paid claim.
Only authenticated accounting reconciliation may advance this state to paid.
Evidence references are validated in repository transactions: receipt rows have
kind `receipt` and trust `authenticated`, payout rows kind `payout` and trust
`authenticated`; acceptance binds authenticated settlement receipt plus state
and finality ancestry. SQL foreign keys alone enforce existence, not these
semantic or cryptographic checks. R7 must reject wrong-kind, observed-only,
wrong-block and wrong-right evidence in all three claim families.

Heads, all scoped to instance and active generation:

- `executed_head`: highest local committed transition;
- `proven_head`: highest contiguous transition with a verified child proof;
  `aggregate_verified` remains a separate window status;
- `l1_included_head`: observed accepted L1 prefix, provisional until finality;
- `finalized_head`: accepted prefix authenticated by verified L1 finality and
  receipt/state evidence. It never rolls back during normal operation.

Within a generation `finalized <= included <= proven <= executed` whenever the
included state is recognized. On observing another submitter's new head, enter
reconciliation rather than fabricating a missing local proof. Non-final heads
can be superseded or demoted; they are not globally monotonic across reorgs.
A contradictory verified-finality certificate is a fatal consensus/trust event,
not an ordinary rollback trigger.

No local operator, failed prover or returned HTTP receipt can set `finalized`.
A coordinator/miner/validator attestation is not the validity proof or GRANDPA.

## 7. L1 inputs, window sealing and freshness

The context builder stores one verified `L1View` with anchor block number/hash,
state root, runtime identity, evidence ID, vault state, exact inbox/queue prefixes
and source transaction/event locators. Current `ContextV3` encodes anchor number;
retain and authenticate the corresponding block hash off-chain without changing
the frozen guest statement. Read every input against that same historical block,
not a mixture of multiple `latest` responses.

`AuthenticatedContext` construction checks evidence types and trust: a verified
finality certificate covers the anchor through authenticated ancestry, state
proofs bind its exact hash/state root, and runtime/code/inbox/queue observations
all belong to that view. A valid evidence ID pointing to a different kind, block
or trust tier fails. SQL foreign keys alone cannot establish this relationship.

Actual deployed v3 rules, not the older publication-v2 rules:

- `NativePublicationInboxV3.append` is permissionless when `admissionOpen()`;
  it forwards whole-rao value to the pinned vault and checks exact native delta.
  It is private-chain-specific (`chainid == 42` in the constructor).
- Each child must consume exactly `min(mature_available, INBOX.limit())`
  deposits after its old cursor, where current `maturity=2` and `limit=4`.
  A coordinator cannot skip a mature required deposit to fit an arbitrary batch.
- Forced records precede deposits and user transactions in the v3 envelope.
  The due prefix is based on the anchor and current cursor, bounded by `K`.
  Current L1 admission checks each child's ending queue checkpoint, not only
  the aggregate's last one. Preserve those checks.
- Invalid forced transactions follow the guest's authenticated discard policy;
  ordinary invalid transactions are rejected before a transition is committed.
  A kept Move abort consumes its actual fee/version effects and remains included.
- User-selected inputs consume only the capacity left after mandatory system
  inputs. If the mandatory prefix itself cannot fit the pinned guest, block
  admission and report an incompatible capacity policy. Never silently omit it.
- A child must advance state root, deposit count or forced cursor. No synthetic
  empty children or skipped heights are valid recovery mechanisms.

Window procedure:

1. Reconcile the last authenticated vault head; choose a verified L1 anchor.
2. Reserve mandatory forced/deposit capacity and choose a bounded user prefix.
3. Prepare each child in order; close a child before a transaction which would
   exceed work/witness/DA/output bounds, then try that transaction in the next
   child. This rollback is before the atomic child commit. A single normal
   transaction that cannot fit gets a stable rejection; it is not half-executed.
4. All children in a window retain the same anchor, profile, epoch, instance and
   serial execution policy. Root/version/TAO/forced cursors and predecessor
   hashes chain exactly. Seal on configured count/cost/bytes or bounded delay.
5. Close the window before expensive proving begins. In v1, no next window is
   executed until this window is finalized; bounded ingress remains available.
6. Aggregate only the selected contiguous verified children. Check both protocol
   count and actual L1 calldata/gas limits. The contract receives all envelopes;
   the aggregate hash is not by itself data availability.

Freshness budget must be checked at admission, before aggregation, and before
signing. Estimate:

`remaining_anchor_blocks > conservative_child_completion + aggregation +
submission/inclusion_margin`, all expressed using measured block/time behavior.

The child term is the remaining **window makespan**, including queue delay and
all children under the configured worker/memory limit. With one worker it sums
remaining child times; it is not the duration of just the slowest child. Anchor
age already includes finality-evidence acquisition delay. R8 must demonstrate
that a measured fresh-window budget fits before normal ingress is enabled.

This is admission/backpressure, not a proof-time guarantee. Also track forced
queue expiry separately. One giant transaction can still take hours. Stop normal
user admission before the resource/deadline budget is exhausted, retaining
mandatory system processing capacity. Do not quietly raise protocol caps or
change the source-pinned profile to make a job fit.

## 8. Prover job and artifact protocol

The coordinator sends an immutable job manifest to an isolated child process:
job ID, attempt/fence, exact input blob references, expected public bytes,
ELF/key/schema/circuit pins, output staging path and resource limits. Use an
argument vector, not shell interpolation of user data. Inputs are read-only.
Workers have no RPC/signing secrets and cannot select a different guest.

Extend the existing host with verification-only import for child and aggregate
bundles. Verification binds the source-qualified ELF/VK, framed input hash,
expected canonical statement, proof mode/circuit version and ordered children.
SDK verification runs before a result can become reusable. Preserve the existing
independent native output comparison and aggregate composition checks.

Artifact publication:

1. Write to a unique attempt directory on the same filesystem as its final store.
2. Finish and sync every file, validate digests and cryptographic proof, write a
   completion manifest, sync it and the directory.
3. Atomically rename to the immutable content-addressed destination and sync its
   parent. If the target exists, verify exact identity instead of overwriting it.
4. CAS the DB job from the expected attempt/fence to succeeded with the artifact ID.

Crash after (3) but before (4): restart verifies/adopts the orphaned complete
artifact. Crash before (3): partial attempt remains diagnostic, never complete.
DB says succeeded but bytes missing/corrupt: integrity failure; stop dependent
submission and repair from a verified replica or reprove that exact job.

Worker recovery:

- Persist process identity (PID + start identity + job/attempt token); never kill
  by PID alone. Process-tree limits cover child helpers, not only the top PID.
- At startup reconcile a surviving owned process before reclaiming its job.
  A lease timeout does not authorize two simultaneous submitters or a stale
  worker result to replace a newer one.
- `pause` retains memory only, excludes paused time from active-compute budget,
  and keeps the supervisor responsive. `stop-after-stage` saves the current
  completed artifact before stopping. `abort` loses only the incomplete stage.
  L1 block/anchor/forced-queue deadlines keep advancing during a local pause;
  resume rechecks freshness and reconciles intents before any signing/submission.
- After process/machine loss, restart the incomplete stage from its immutable
  inputs. SP1 6.10.0 does not expose persistent intra-proof resume. Completed
  child proofs survive; incomplete child or aggregate computation does not.
- Memory/disk/time thresholds use measured data and explicit operator settings;
  no automatic restart storm. Backoff and bounded attempts are persisted.

## 9. L1 submitter and signer separation

One signer lane owns the nonce sequence per `(genesis, EVM chain ID, signer)`.
It is an EOA for the current contract: aggregate admission checks `msg.sender ==
tx.origin` and rejects a contract sender. A multisig/contract relayer cannot be
substituted without a separately reviewed protocol change.

Before signing, revalidate active generation, aggregate identity, fresh accepted
vault predecessor/root/version/boundary, anchor age, code identities and lifecycle.
Simulate the exact call as a diagnostic; the successful receipt/finality is the
actual outcome. A race with another submitter or escape can still revert.

Persist in order:

1. Immutable intent: operation, destination, exact calldata/value, expected
   head/leaf effect and idempotency identity.
2. Reserved nonce slot and a signing request bound to the intent.
3. Exact signed bytes, transaction hash, fee parameters and signer identity.
4. Broadcast attempt timestamp/result; retain ambiguity on lost responses.
5. Authenticated inclusion, execution status, expected events/state and finality.

Step 2 persists a `signing_requests` row **before** key invocation: request ID,
lane/key identity and exact typed unsigned transaction (chain, nonce, destination,
value, calldata, gas and fees), plus signing digest. The signer is sign-only and
never broadcasts. Retry a timed-out signing request with the same ID/preimage;
verify any returned bytes against that preimage. CAS the signed response/hash
into the journal before sending. A fee replacement creates a linked new signing
request under the same intent/nonce. Test crashes before invocation, after return
but before persistence, and after persistence but before broadcast.

Crash before broadcast: send the already saved signed bytes. Crash after a lost
RPC reply: query the same hash and signer nonce; optionally rebroadcast the same
bytes. If fees must be replaced, retain one intent/nonce and link all attempts;
never allow arbitrary replacement calldata/value. At startup reconcile every
unresolved nonce before assigning a new conflicting one. A nonce consumed by
an unknown external transaction is a blocked conflict requiring reconciliation,
not evidence of this intent's success.

A successful equivalent head accepted by another submitter may satisfy an intent
only after the runtime verifies the exact accepted range, payload and finality.
A reverted transaction is recorded, fees are not hidden, and retries are limited
by the classified cause. Proof/head/escape mismatch requires replanning; an RPC
transport error does not.

The prover cannot access the signer. Development keys are permitted only for a
validated private dev profile. Public key custody, EOA operational policy and
secure remote transport are separate release gates; no embedded Alith key is a
production configuration default.
The initial receipt profile supports the qualified legacy chain-42 transaction
format. The submitter must not select another format (including EIP-1559) until
its receipt verification path is separately supported and qualified.

## 10. L1 canonicality, finality and reconciliation

Retain two L1 cursors: `observed` and `verified_finalized`. RPC observations are
useful for progress, preflight and early conflict detection; they do not credit
an authenticated deposit or advance the finalized L2 head.

The finality module verifies from a configured trust anchor:

- linked Substrate headers, correct genesis, justification signatures/threshold;
- set ID and authenticated authority-set changes where supported;
- ancestry of the relevant settlement/claim headers;
- supported executing-runtime identity and Frontier receipt mapping;
- successful transaction/expected calldata binding and canonical event effects;
- vault/root/boundary/outbox/cursor state proofs needed for head promotion.

Persist evidence bytes and verifier version/digests before atomically promoting
the finalized head, deposit eligibility and withdrawal index. Authenticated data
must be complete: a missing deposit/forced event or absent storage proof is a
hold, not an empty list. A submitter restart must be able to reconstruct status
without trusting the previous process's boolean.

The qualified private verifier currently assumes its pinned genesis and one
fixed authority set, rejects authority changes, and authenticates runtime pins.
The pinned node exposes no dedicated GRANDPA proof/subscription RPC. The current
live collector reads stored justifications through `chain_getBlock` and rebuilds
the `SignedBlock` export without stopping the node; offline node DB export is an
older acquisition path. Justifications are persisted at the first
finalized block and 512-block boundaries. **512 is evidence availability cadence,
not the underlying finalization delay.**

Two separate finality-delivery implementations are therefore required:

- First local runtime: automate live proof-byte capture, retain immutable
  blocks/headers, explicitly report delayed evidence, and bound scan time,
  export bytes and disk consumption. The current verifier still requires blocks
  1..N; caching saves downloads but does not create incremental verification.
  A validated incremental checkpoint API is separate implementation work.
- Public-network gate: qualify a supported justification stream/proof endpoint
  or pinned local exporter, incremental header/authority transitions and runtime
  upgrades. Include standard/forced authority changes and equivocation tests.
  No `chain_getFinalizedHead` fallback may label a result cryptographically final.

Receipt/payout adaptation is also required before R8. The Python capture tools
assume a single EVM transaction at fixed Substrate/Ethereum indices and a
one-leaf outbox. The Rust receipt verifier supports explicit multiple indices
but only restricted dev-signed block shapes. R7 must derive target locators,
build actual leaf paths, and reconcile relevant same-block effects. An isolated
claim's exact balance-delta equation cannot be reused for a block containing
other claims, deposits, fees or beneficiary transfers. Unsupported shapes hold;
they never silently finalize. See [the exact reuse boundaries](COMPONENTS.md#2-reuse-boundaries-and-corrections-from-source-inspection).

Reorg/restart policy:

- An unfinalized observed branch may be replaced. Mark orphaned inclusion
  attempts, reconcile nonce/hash, and preserve all old evidence.
- A retained verified-finalized L1 anchor cannot normally reorg. A contradictory
  verified result halts the instance for trust/consensus incident handling.
- Local speculative children may still expire even when their anchor remains
  canonical. Before rebuilding, reconcile all signed/broadcast submissions; do
  not create a conflicting suffix while an old submission can still be accepted.
- Once it is established that the old suffix cannot be accepted (for example
  anchor age makes every old submission invalid), or its canonical result is
  definitively known, supersede the generation and restore the last authenticated
  finalized snapshot. Revalidate original signed user intents under a new anchor.
- New anchor means potentially new mandatory deposit/forced input and changes
  every descendant statement hash. It generally requires new execution,
  witnesses and proofs; reusing the old cryptographic proof with relabeled
  metadata is forbidden.

Runtime upgrade hold is not a complete custody defense. The existing
[runtime-compatibility record](../runtime-compatibility.md) says this runtime's
EVM contract cannot authenticate the currently executing Wasm in the same
value-moving call. An off-chain watcher can stop this operator, not other
callers. Public funding requires that separate protocol/native guard problem to
be resolved and audited; monitoring alone does not close it.

## 11. Withdrawals, forced inclusion and escape lifecycle

Normal withdrawal support includes a durable index of each obligation's exact
leaf, height/index, intent, beneficiary, amount, siblings and accepted outbox root.
After authenticated aggregate acceptance, expose a claim package. Claim submission
is permissionless on the contract; the runtime relayer sends only explicitly
requested/authorized claims under its gas policy. It cannot rewrite a beneficiary.
An external claimant's successful payment is recognized by authenticated receipt
and nullifier/state effects, not treated as a duplicate local payment to repeat.

Persist three right families. `withdrawals` stores transition-backed outbox
withdrawals/issued refunds. `freezes` authenticates the frozen checkpoint and
inbox cursor/tail; `frozen_rights` stores either an account escape keyed by Move
account address or an unconsumed deposit refund keyed by inbox index. Neither
requires an invented outbox leaf or L2 transition. Each package binds its source
proof, immutable recipient/amount and family-specific nullifier. The relayer's
intent/expected effect binds exactly one family and right ID; repository checks
reject a claim method, beneficiary or amount that does not match that right.

`claimOutbox` is valid before and after escape for previously accepted outboxes.
Use both position and intent nullifiers; verify paid counters/reserve and exact
native deltas. Failed deposit issuance creates a different outbox kind and must
remain distinguishable from an unconsumed-deposit refund.

Escape must follow the **actual aggregate-v3 contracts**, not a historical draft:

- `_overdue()` is false if forced queue cursor equals tail. Otherwise it tests
  the oldest unconsumed enqueue block against
  `EXPIRY_WINDOW = queue.DEADLINE_BLOCKS + MAX_ANCHOR_AGE + grace`, strictly `>`.
- `triggerEscape()` is permissionless only under that condition and permanently
  freezes accepted root/version/supply and inbox tail, closes the queue and
  normal admission. It is not a generic wall-clock/no-heartbeat timeout.
- `claimEscape` verifies actual account balance/recipient against the frozen JMT
  root and enforces one account exit. `refundUnconsumed` applies only to the
  frozen unconsumed deposit suffix. Existing outbox claims remain distinct.

Runtime lifecycle: `running -> blocked_overdue -> frozen` (the final transition
requires authenticated freeze evidence; an observation alone remains a hold).
Before authenticated freeze, stop creating new local value-moving work while
checking canonical state. After verified freeze, no normal proof submission or
new intake is scheduled. Preserve snapshots, locked/free asset semantics,
nullifiers, outboxes and original refund identities. Provide witness/package
construction for the contract's authorized exits; do not invent application
unwinds, transfer locked assets as free balances, or auto-trigger administrative
sweeps.

Critical gap: if the operator simply disappears with an empty forced queue,
this deployed predicate does not by itself become overdue. The runtime plan
cannot turn it into a general inactivity escape. Public liveness/exit guarantees
need an explicit protocol decision and tests; local runtime completion must
state exactly which queue-triggered escape it exercised.

## 12. APIs and operator behavior

Proposed versioned endpoints (not yet implemented):

| API | Request/result contract |
| --- | --- |
| `POST /v3/transactions` | Canonical signed bytes + idempotency key; returns durable tx ID and queued status |
| `GET /v3/transactions/{id}` | Generation, ordered execution attempts, Move outcome, proof/inclusion/finality refs; no overloaded success boolean |
| `GET /v3/heads` | Executed/proven/included/finalized heads with profile/instance, generation and L1 origin/evidence |
| `GET /v3/deposits/{index}` | Observed/finalized/eligible/consumed/refund state and source record |
| `GET /v3/withdrawals/{intent}` | Exact beneficiary/amount, claim package, accepted outbox and payout-finality status |
| `POST /v3/withdrawals/{intent}/relay` | Explicit authenticated relay request; idempotent intent, beneficiary immutable |
| `GET /v3/rights/{id}` / `POST /v3/rights/{id}/relay` | Family-tagged outbox, frozen-account exit or unconsumed-deposit refund package/status; same authenticated relay policy |
| `GET /v3/jobs/{id}` | Phase/attempt, resource metrics, artifact status and structured failure; no unsupported percent/ETA |
| `POST /v3/admin/control` | Authenticated pause/drain/resume; immutable audit record; cannot override proof/contract/finality checks |
| `GET /health` / `GET /ready` | Liveness separately from ability to accept work; typed blocked reason |

A client submits signed transactions, not an arbitrary trusted `ContextV3`, root,
profile, deposit list or witness. Internal miner/validator work endpoints carry
those server-built values under a versioned signed domain. Retain existing
loopback-only transport for the first release. Public exposure requires TLS,
request-size/rate/queue limits, authenticated administration and key separation.

Persist the order assigned at admission; preserve per-sender sequence rules and
report expiration/nonce conflicts on re-admission. Queue exhaustion returns a
retryable overload response before claiming durable acceptance. HTTP disconnect
does not cancel a durable accepted request. Querying a superseded execution must
show its history and current state rather than silently rewriting its receipt.

## 13. Resource policy, observability and retention

Operational limits are recorded with a revision and audit entry:
maximum ingress count/bytes, witness/request size, mandatory-system reserve,
child work/bytes/gas, window count/calldata/gas, active proving slots, active
compute allowance, memory/disk floors, artifact retention and retry backoff.
They must be no looser than the source-qualified guest and deployed contract.
Initial values are chosen from measurements; this document does not finalize
provisional monetary policy or promise a particular proof duration.

Metrics include head distance, oldest queued intent, anchor blocks remaining,
oldest forced deadline, verified-finality lag/evidence age, job attempts/lease,
proof elapsed active/paused time, RSS/footprint, disk free, witness/DA bytes,
nonce backlog and each withdrawal stage. Logs include job/window/generation/
transaction/evidence IDs and typed cause, but never secrets or raw signing keys.

A phase transition has a durable audit record. Alert on proof/public mismatch,
unknown nonce consumption, source pin/runtime drift, finalized-root disagreement,
missing/corrupt artifacts, capacity failure of mandatory inputs and escape risk.
No automatic promotion/retry may suppress these invariants.

Backups bind SQLite snapshot and artifact manifest to a chain profile and
finalized checkpoint. On restore, verify DB integrity, artifact hashes and
finality, reconcile external transactions, then open admission. Unfinalized
attempt garbage may be reclaimed only after retention policy and reference
checks; accepted outbox/exit witness availability is a separate retained right.

Use SQLite's Online Backup API for a live consistent snapshot, not a plain copy
of the live DB file. Hold an artifact-pruning barrier before opening the backup
snapshot; capture its referenced immutable-artifact inventory, pin those files
before releasing the barrier, then verify/copy them and
atomically publish the backup manifest. Bound backup retries/WAL growth and
report long-lived readers that prevent checkpoint progress. WAL is part of live
database state; do not delete it to reclaim space. Same-filesystem rename gives
publication atomicity, not a substitute for data/metadata flushes. Storage and
backup acceptance follow the [official durability references](REFERENCES.md#sqlite-and-filesystem-durability).

## 14. Bootstrapping, migration and shutdown

Fresh v3 boot:

1. Acquire exclusive local instance ownership, then validate configured chain,
   immutable profile, ELF/VKs and deployed contracts. SQLite's short writer
   lock is not sufficient to prevent two signers/schedulers. Use an OS-held
   instance lock and recorded boot/start identity as described in
   [startup ownership](COMPONENTS.md#4-startup-ownership-and-restart-decision-table).
2. Initialize a new v3 DB from the qualified zero-supply genesis, or import a
   fully authenticated v3 checkpoint and state snapshot whose root/version and
   retained liabilities are independently verified.
3. If vault is uninitialized, schedule the typed bind-only child/aggregate using
   the same job/outbox machinery and wait for authenticated acceptance. Inbox
   intake is closed before this bind; do not fabricate a deposit beforehand.
4. Reconcile inbox/queue/vault and all persisted signed intents, then serve.

Do not rename a legacy database's anchor or synthesize witnesses for its old
windows and call them v3 history. An explicit asset/state migration needs its
own conservation/proof/key/genesis design and is outside automatic startup.
Schema migration of an existing **v3** DB needs versioned migrations, backup,
atomic application and invariants; failure leaves the old schema readable.

Drain stops new intake, finishes or deliberately pauses owned stages, persists
status and releases leases only when workers are reconciled. Abrupt restart
loads durable state, verifies surviving process identities, adopts valid
artifacts and reconciles L1 intents before any new signing. No operator has to
construct BCS context/witness files or run a numbered sequence of scripts.

## 15. Implementation sequence and review slices

These are dependent work packages, not elapsed-time estimates. PR #327 is the
verified component base; runtime work should be a separate dependent branch/PR
stack after its required base is available. Each slice carries its own local
checks and must not advertise a fully wired runtime before the acceptance gate.

| Phase | Deliverable | Depends on | Exit criterion |
| --- | --- | --- | --- |
| R0 | Finalized design, pins/types/status contracts, schema migrations | Baseline | Identity vectors and schema tests; all non-goals explicit |
| R1 | Shared native v3 preparation and serial peer protocol | R0 | Normal node prepares exactly the same inputs/906 bytes as guest qualification; wrong profile/parallel paths reject |
| R2 | Versioned ledger + state history + atomic job commit + ingress/status API | R1 | Crash at every commit boundary has all-or-none effects; no committed v3 transition without proof input/job |
| R3 | Authenticated L1 observer/context builder, bounded live justification capture, fresh bootstrap | R0/R1 | Exact mandatory mature/forced prefix from one verified anchor; wrong chain/runtime/missing or pruned evidence blocks |
| R4 | Single-window sequencing, sealing and deadline/backpressure | R2/R3 | Legal contiguous children only; oversized/missing system inputs cannot be silently dropped |
| R5 | Isolated prover worker, leases/fencing, artifact import and recovery | R2/R4 | Restart reuses finished proof; incomplete stage reruns; late/corrupt/mixed-pin results cannot promote |
| R6 | Aggregate scheduler + durable signer/nonce manager | R5 | Exact ordered aggregate; signed-before-send journal; all ambiguity/replacement cases reconcile without second logical payment |
| R7 | Authenticated finality/head promotion, dynamic receipt locators, multi-leaf claim/exit packages and block accounting | R3/R6 | Only verified acceptance promotes; supported multi-transaction blocks reconcile; normal/refund/escape identities retained |
| R8 | Real normal-API local E2E + fault injection + operator guide | R1-R7 | Definition of done in section 16; no manual per-stage orchestration |
| R9 | Public-chain compatibility/policy/audit gate | R8 + separate protocol work | General authority/runtime support, native-call compatibility, measured capacity and funding approval |
| R10 | Multiple in-flight windows / remote GPU workers | R8 + measured demand | Correct rebase/nonce/lease recovery under concurrency; benchmarked 2/8/32/64 ranges |

Independent implementation lanes after R0: shared executor/peer adapter;
store/jobs/artifacts; L1 observer/submitter/finality; test harness/fixtures/docs.
The leader owns interfaces and integration. No lane changes guest public-value
semantics, monetary policy or deployed contract admission to accommodate an
orchestration bug. Such a change is a separate reviewed protocol revision.

## 16. Acceptance and failure matrix

Normal-path acceptance must begin with ordinary API ingress and end at durable
status queries, not with `settlement-inputs` fixture assembly by the operator.
Use a fresh isolated local chain and v3 DB; real SDK/ELF/VKs, verifier, native
precompiles and GRANDPA evidence. A harness may automate setup and faults, but
cannot create missing runtime jobs or manually patch state to advance stages.

Required scenarios:

- bind bootstrap, real deposit, signed publish/call, kept abort, storage refund,
  nested withdrawal, authorized relay, finalized native payout and exact reserve;
- mandatory mature deposits across multiple children; forced valid and policy
  discard records; exact queue checkpoints and retained per-height outboxes;
- repeat client request, reconnect after acknowledgement loss, invalid signatures,
  expired/nonce-conflicting requests, oversized single transaction and no-progress;
- queue-triggered escape/freeze with pending/accepted outboxes and unconsumed
  deposits; proof submission stops, claim/refund/exit packages use frozen state.
- Multiple supported EVM transactions in one block, nonzero target indices,
  multiple outbox leaves and same-block claim/deposit effects; correct paths and
  accounting, with unsupported attribution held as `payout_accounting_pending`.

| Failure injection | Required result |
| --- | --- |
| Before/after durable ingress insert | Stable idempotent tx identity, no phantom acknowledgement |
| During execution / before ledger commit | No canonical state mutation or phantom proof job |
| After ledger commit / before worker notification | Restart discovers the already committed job |
| During child or aggregate proving | Completed independent stages retained; only unfinished stage restarts |
| During artifact write / after rename before DB success | Partial is rejected; complete orphan can be verified and adopted |
| Lease expiry / late worker result | Fenced stale attempt cannot promote or overwrite current generation |
| Wrong ELF/VK/profile/public values / corrupt witness/proof | Fail closed before head/signing advancement |
| After nonce reservation / after signing / lost broadcast reply | Reconcile exact intent, nonce and signed hash; no new logical payment |
| L1 revert / fee replacement / external nonce use | Typed result, bounded policy, linked attempts; no invented success |
| L1 inclusion reorg / delayed evidence | Demote observed inclusion; finalized head unchanged |
| Stale anchor with pending submission | Resolve acceptance/expiry first, then explicit generation supersession/replay |
| During prefix finalization / speculative branch cut | Atomic checkpoint/state/heads/memberships/rights/jobs/intent transition; finalized prefix retained |
| Runtime/authority change or invalid justification | Local unsupported profile holds; public implementation verifies transitions or rejects |
| Escape becomes eligible or freezes during proof | No new normal submission after freeze; immutable prior rights retained |
| Kill/reboot/restart at each durable boundary | Reconstruct state/status automatically without duplicate deposit/claim |
| Restore backup / missing accepted claim data | Verify root/evidence/artifacts before admission; refuse incomplete liability history |
| Two coordinator starts / stale owner PID | One instance owner; no duplicate signer/prover scheduling or PID-only kill |
| Disk full / failed sync / WAL backup starvation | No false durable acknowledgement or successful backup; bounded hold |
| Missing history / unsupported block shape / extra same-block effects | No RPC-only finalization or falsely attributed payout; typed supported-profile hold |

Testing layers:

1. Codec/state-machine/SQLite crash tests, bounded model/property tests for
   prefix/head/fencing/nonce/reserve invariants.
2. Differential full-state/sparse/guest execution against the same v3 profile.
3. Mock RPC/prover failure injection for orchestration only, labelled as such.
4. Small real proof jobs to test serialization/import and stage restart.
5. Full normal-API private-chain run plus at least one interrupted real run.
   Destructive tests use disposable child jobs/chains, never the retained #326
   or historical #205 evidence. Broad crash matrices need not generate a fresh
   multi-hour proof for every row; report which rows used real artifacts/provers.
6. On the exact published tip: targeted Rust/Python/Foundry checks, formatting,
   diff/static checks and a machine-readable evidence manifest. Hosted CI billing
   failures do not count as passing checks.

**Done means:** starting the configured node is sufficient to accept supported
signed Move transactions and derive actual L1 inputs, execute/commit atomically,
produce/verify real proofs, submit/reconcile L1 acceptance, expose authenticated
finality and claim packages, relay explicitly authorized claims, and recover from
faults without operator-created intermediate files or duplicate logical payment.
The evidence must name the network/profile/pins and distinguish every trust tier.
Public deployment, distributed throughput and arbitrary mid-proof reboot recovery
remain separate claims.

## 17. Reference design decisions

The [reference ledger](REFERENCES.md) records retrieval date, upstream source
pins and the precise pattern transferred. The principal choices are:

- OP Stack: control/derivation separated from deterministic execution; retain
  L1 origins and separate local/included/finalized progress. Do not import its
  optimistic dispute/challenge semantics or Ethereum Engine API.
- ZKsync: sealed durable batches, witness/prover job persistence and L1 sender
  attempt history. Adapt the guarantees to SQLite and SP1; do not import its
  VM, bootloader, three-contract-phase lifecycle or database dependencies.
- Archived Polygon zkEVM: contiguous verified-range aggregation and pending
  transaction reconciliation as supplemental historical examples only.
- GRANDPA upstream: authenticated justification and voter-set transitions, with
  Ranvier's current fixed-set limitation stated as a separate release blocker.

Review decisions still required before public release: calibrated proving/DA
caps and finality-delivery SLO; currently executing-runtime compatibility guard;
empty-queue inactivity escape policy; authenticated migration/upgrade procedure;
public transport/key custody and claim-relay funding policy. These do not block
writing the local runtime, but no implementation may silently invent their values
or imply that a local operational monitor substitutes for an on-chain guarantee.

## 18. Decision record and pre-mortem

**Decision:** one coordinator-owned SQLite runtime, shared serial v3 preparation,
isolated durable proof jobs, and initially one settlement window until verified
finality. Keep the existing qualified guest/contract protocol unchanged.

**Principles:** one canonical state authority; atomic work persistence;
cryptographic identity before reuse; observation is not finality; completed
work and user rights survive crashes.

**Top drivers:** close the normal-node integration gap; prevent money/nonce and
state/proof divergence on recovery; fit measured local resources before scaling.

**Alternatives considered:**

| Option | Advantages | Cost / decision |
| --- | --- | --- |
| One DB owner + isolated prover, one window | Smallest atomic boundary, bounded speculative suffix, reuse existing SQLite | Lower throughput and delayed execution while finality evidence arrives; chosen first |
| One DB owner + multiple in-flight windows | Higher utilization, earlier execution acknowledgements | Descendant invalidation, anchors and nonce backlog substantially harder; viable follow-up R10 |
| Separate coordinator/prover services with durable broker/database | Independent deployment/scaling and worker fleet management | More consistency/operational surfaces and dependencies; defer until workload requires it |

**Why chosen:** the observed failure was lifecycle/recovery integration, and a
single coordinator already owns the durable ledger. Process isolation is needed
for expensive SP1 work; distributed storage is not needed to establish the first
normal-API end-to-end guarantee.

**Consequences:** a fresh anchor may already be old when delayed finality evidence
arrives; execution also pauses between windows. R8 must measure anchor feasibility
and evidence lag and may fail qualification rather than relaxing pins. A single
large transaction remains indivisible; chunking reduces loss between transactions,
not within that proof. These limitations are explicit operating constraints.

**Pre-mortem (failure -> mitigation -> verification):**

1. A crash commits money/state but loses proving work -> atomic state/input/job
   commit -> kill at each R2 write boundary and verify all-or-none state.
2. A timed-out send actually pays, then recovery pays again -> persist exact
   intent/nonce/signed bytes, reconcile all attempts -> lost-response, reorg,
   replacement and external-claim tests; finalized native balance/nullifier checks.
3. Proof completion arrives after anchor expiry or incompatible runtime change ->
   bounded admission, fresh-pin checks, pending-send reconciliation, explicit
   generation supersession -> stale-anchor and runtime-drift injection; no invalid
   proof reuse or RPC-only promotion.

**Expanded verification:** section 16 covers unit/store/state-machine invariants,
executor/prover/L1 integration, real API E2E and restart faults. Observability
tests additionally assert that each fault exposes the expected blocked reason,
phase/evidence tier and head lag, with no false success or leaked signer material.

**Follow-ups:** R0 locks interfaces and validates this schema sketch; R8 proves
the runtime claim; R9 resolves public protocol/operational gates; R10 measures
and adds concurrency. None of this document is a runtime implementation or
authorization to deploy or merge.

Review repairs: added distinct frozen right families, atomic finalized-prefix
promotion and speculative branch cut, durable pre-signing requests, deterministic
forced selection, immutable sealed-window membership and typed L1 evidence linkage.
