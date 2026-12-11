-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Executable DESIGN SKETCH, not a production migration. See PLAN.md.
-- SQLite >= 3.37 (STRICT); all connections enable FK/WAL/FULL and a busy timeout.
-- BLOB digests are 32 bytes; money is fixed-width unsigned big-endian, never REAL.
-- CHECKs/FKs do not verify cryptography, ancestry, valid state transitions or CAS.
-- The repository layer must enforce those checks in short BEGIN IMMEDIATE writes.
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;

CREATE TABLE profile (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    profile_id BLOB NOT NULL UNIQUE CHECK (length(profile_id) = 32),
    genesis_hash BLOB NOT NULL CHECK (length(genesis_hash) = 32),
    evm_chain_id BLOB NOT NULL CHECK (length(evm_chain_id) = 32),
    instance_id BLOB NOT NULL CHECK (length(instance_id) = 32),
    canonical_profile BLOB NOT NULL,
    schema_version INTEGER NOT NULL CHECK (schema_version > 0)
) STRICT;

-- Each evidence blob binds a verifier build, raw objects and explicit trust tier.
CREATE TABLE l1_evidence (
    evidence_id BLOB PRIMARY KEY CHECK (length(evidence_id) = 32),
    kind TEXT NOT NULL CHECK (kind IN ('observation','finality','receipt','state','payout')),
    block_hash BLOB NOT NULL CHECK (length(block_hash) = 32),
    block_number INTEGER NOT NULL CHECK (block_number >= 0),
    verifier_id BLOB CHECK (verifier_id IS NULL OR length(verifier_id) = 32),
    trust TEXT NOT NULL CHECK (trust IN ('observed','authenticated','rejected')),
    manifest BLOB NOT NULL,
    CHECK (trust != 'authenticated' OR verifier_id IS NOT NULL)
) STRICT;

CREATE TABLE l1_views (
    view_id BLOB PRIMARY KEY CHECK (length(view_id) = 32),
    anchor_number INTEGER NOT NULL CHECK (anchor_number >= 0),
    anchor_hash BLOB NOT NULL CHECK (length(anchor_hash) = 32),
    finality_evidence BLOB NOT NULL REFERENCES l1_evidence(evidence_id),
    state_evidence BLOB NOT NULL REFERENCES l1_evidence(evidence_id),
    canonical_context BLOB NOT NULL,
    exact_input_prefixes BLOB NOT NULL
) STRICT;

-- Snapshot manifests cover state/JMT nodes, retained liabilities and artifacts.
CREATE TABLE checkpoints (
    checkpoint_id BLOB PRIMARY KEY CHECK (length(checkpoint_id) = 32),
    height INTEGER NOT NULL CHECK (height >= 0),
    transition_id BLOB NOT NULL CHECK (length(transition_id) = 32),
    root BLOB NOT NULL CHECK (length(root) = 32),
    state_version INTEGER NOT NULL CHECK (state_version >= 0),
    source_generation INTEGER CHECK (source_generation IS NULL OR source_generation >= 0),
    kind TEXT NOT NULL CHECK (kind IN ('qualified_genesis','finalized')),
    evidence_id BLOB REFERENCES l1_evidence(evidence_id),
    snapshot_manifest BLOB NOT NULL,
    CHECK (kind != 'finalized' OR (evidence_id IS NOT NULL AND source_generation IS NOT NULL))
) STRICT;

CREATE TABLE generations (
    generation INTEGER PRIMARY KEY CHECK (generation >= 0),
    base_checkpoint BLOB NOT NULL REFERENCES checkpoints(checkpoint_id),
    status TEXT NOT NULL CHECK (status IN ('active','superseded')),
    reason TEXT NOT NULL
) STRICT;
CREATE UNIQUE INDEX one_active_generation ON generations(status) WHERE status = 'active';

CREATE TABLE runtime (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    profile_id BLOB NOT NULL REFERENCES profile(profile_id),
    active_generation INTEGER NOT NULL REFERENCES generations(generation),
    finalized_checkpoint BLOB NOT NULL REFERENCES checkpoints(checkpoint_id),
    canonical_state_head BLOB NOT NULL, -- (generation,height,digest,root,version).
    revision INTEGER NOT NULL CHECK (revision >= 0),
    lifecycle TEXT NOT NULL CHECK (lifecycle IN
        ('starting','reconciling','running','draining','stopped','paused_operator',
         'blocked_resource','blocked_finality','blocked_pin_mismatch','blocked_overdue','frozen','fatal_invariant')),
    -- Canonical encodings of (height, transition digest, origin/evidence).
    -- Library checks finalized <= included <= proven <= executed and ancestry.
    executed_head BLOB NOT NULL,
    proven_head BLOB NOT NULL,
    included_head BLOB NOT NULL,
    finalized_head BLOB NOT NULL,
    observed_l1_cursor BLOB NOT NULL,
    verified_l1_cursor BLOB NOT NULL,
    settings_revision INTEGER NOT NULL CHECK (settings_revision >= 0),
    resource_settings BLOB NOT NULL
) STRICT;

CREATE TABLE ingress (
    tx_id BLOB PRIMARY KEY CHECK (length(tx_id) = 32),
    signed_bytes BLOB NOT NULL,
    admitted_order INTEGER NOT NULL UNIQUE CHECK (admitted_order >= 0),
    status TEXT NOT NULL CHECK (status IN ('queued','reserved','executed_local','rejected')),
    rejection_code TEXT
) STRICT;
-- Several client keys may refer to the same signed transaction. A key cannot
-- silently be rebound to another tx. Scope includes the authenticated client.
CREATE TABLE request_keys (
    client_scope TEXT NOT NULL,
    request_key TEXT NOT NULL,
    tx_id BLOB NOT NULL REFERENCES ingress(tx_id),
    PRIMARY KEY (client_scope, request_key)
) STRICT;

CREATE TABLE windows (
    window_id BLOB PRIMARY KEY CHECK (length(window_id) = 32),
    generation INTEGER NOT NULL REFERENCES generations(generation),
    view_id BLOB NOT NULL REFERENCES l1_views(view_id),
    first_height INTEGER NOT NULL CHECK (first_height >= 0),
    child_count INTEGER NOT NULL CHECK (child_count BETWEEN 0 AND 64),
    state TEXT NOT NULL CHECK (state IN
        ('building','sealed','proving','proof_ready','submit_pending','included',
         'finalized','reconcile_required','superseded','blocked')),
    UNIQUE (window_id, generation),
    CHECK (state IN ('building','superseded','blocked') OR child_count > 0)
) STRICT;
CREATE UNIQUE INDEX one_unfinished_window ON windows(generation)
    WHERE state NOT IN ('finalized','superseded');

CREATE TABLE artifacts (
    artifact_id BLOB PRIMARY KEY CHECK (length(artifact_id) = 32),
    relative_path TEXT NOT NULL UNIQUE,
    manifest BLOB NOT NULL,
    verifier_id BLOB NOT NULL CHECK (length(verifier_id) = 32),
    status TEXT NOT NULL CHECK (status IN ('verified','missing','corrupt'))
) STRICT;

-- Identity/input/profile fields are immutable after insertion; only lifecycle
-- columns change. Success requires SDK verification AND expected public bytes.
CREATE TABLE proof_jobs (
    job_id BLOB PRIMARY KEY CHECK (length(job_id) = 32),
    profile_id BLOB NOT NULL REFERENCES profile(profile_id),
    kind TEXT NOT NULL CHECK (kind IN ('child','aggregate')),
    immutable_manifest BLOB NOT NULL,
    request_bytes BLOB NOT NULL,
    expected_public BLOB NOT NULL,
    state TEXT NOT NULL CHECK (state IN
        ('queued','leased','running','verifying','succeeded','retry_wait',
         'paused','failed_permanent','superseded')),
    fence INTEGER NOT NULL CHECK (fence >= 0),
    retry_after_ms INTEGER,
    artifact_id BLOB REFERENCES artifacts(artifact_id),
    CHECK ((kind = 'child' AND length(expected_public) = 906)
        OR (kind = 'aggregate' AND length(expected_public) = 1041)),
    CHECK (state != 'succeeded' OR artifact_id IS NOT NULL)
) STRICT;

CREATE TABLE transitions (
    generation INTEGER NOT NULL,
    height INTEGER NOT NULL CHECK (height >= 0),
    transition_id BLOB NOT NULL CHECK (length(transition_id) = 32),
    window_id BLOB NOT NULL,
    child_index INTEGER NOT NULL CHECK (child_index BETWEEN 0 AND 63),
    parent_digest BLOB NOT NULL CHECK (length(parent_digest) = 32),
    public_values BLOB NOT NULL CHECK (length(public_values) = 906),
    -- Request includes canonical context, envelope AND mandatory sparse witness.
    child_job_id BLOB NOT NULL REFERENCES proof_jobs(job_id),
    native_receipt BLOB NOT NULL,
    disposition TEXT NOT NULL CHECK (disposition IN ('tentative','finalized','superseded')),
    PRIMARY KEY (generation, height),
    UNIQUE (generation, transition_id),
    UNIQUE (window_id, child_index),
    FOREIGN KEY (window_id, generation) REFERENCES windows(window_id, generation)
) STRICT;

CREATE TABLE user_membership (
    generation INTEGER NOT NULL,
    height INTEGER NOT NULL,
    user_index INTEGER NOT NULL CHECK (user_index >= 0),
    tx_id BLOB NOT NULL REFERENCES ingress(tx_id),
    active INTEGER NOT NULL CHECK (active IN (0,1)),
    PRIMARY KEY (generation, height, user_index),
    FOREIGN KEY (generation, height) REFERENCES transitions(generation, height)
) STRICT;
CREATE UNIQUE INDEX one_active_user_execution ON user_membership(tx_id) WHERE active = 1;

CREATE TABLE canonical_state (
    state_key BLOB PRIMARY KEY,
    state_value BLOB NOT NULL
) STRICT;
CREATE TABLE state_deltas (
    generation INTEGER NOT NULL,
    height INTEGER NOT NULL,
    state_key BLOB NOT NULL,
    old_value BLOB, -- NULL means absent, distinct from an empty value.
    new_value BLOB,
    PRIMARY KEY (generation, height, state_key),
    FOREIGN KEY (generation, height) REFERENCES transitions(generation, height)
) STRICT;

-- Ordered dependencies are a DAG validated in code, never a mutable set.
CREATE TABLE job_dependencies (
    job_id BLOB NOT NULL REFERENCES proof_jobs(job_id),
    ordinal INTEGER NOT NULL CHECK (ordinal BETWEEN 0 AND 63),
    child_job_id BLOB NOT NULL REFERENCES proof_jobs(job_id),
    child_artifact_id BLOB NOT NULL REFERENCES artifacts(artifact_id),
    PRIMARY KEY (job_id, ordinal),
    UNIQUE (job_id, child_job_id),
    CHECK (job_id != child_job_id)
) STRICT;
CREATE TABLE window_aggregate (
    window_id BLOB PRIMARY KEY REFERENCES windows(window_id),
    job_id BLOB NOT NULL REFERENCES proof_jobs(job_id)
) STRICT;
CREATE TABLE proof_attempts (
    job_id BLOB NOT NULL REFERENCES proof_jobs(job_id),
    fence INTEGER NOT NULL CHECK (fence > 0),
    worker_id TEXT NOT NULL,
    process_identity BLOB, -- Host/boot/PID/start identity, not PID alone.
    lease_until_ms INTEGER NOT NULL CHECK (lease_until_ms >= 0),
    active_compute_ms INTEGER NOT NULL CHECK (active_compute_ms >= 0),
    paused_ms INTEGER NOT NULL CHECK (paused_ms >= 0),
    status TEXT NOT NULL CHECK (status IN ('owned','paused','completed','lost','failed','stale')),
    staging_path TEXT NOT NULL,
    error_code TEXT,
    PRIMARY KEY (job_id, fence)
) STRICT;

CREATE TABLE submission_intents (
    intent_id BLOB PRIMARY KEY CHECK (length(intent_id) = 32),
    operation TEXT NOT NULL CHECK (operation IN ('bind','aggregate','outbox_claim','escape_claim','refund')),
    window_id BLOB REFERENCES windows(window_id),
    destination BLOB NOT NULL CHECK (length(destination) = 20),
    calldata BLOB NOT NULL,
    value_wei BLOB NOT NULL CHECK (length(value_wei) = 32),
    expected_effect BLOB NOT NULL,
    status TEXT NOT NULL CHECK (status IN
        ('prepared','signed_durable','broadcast_unknown','included','finalized',
         'reverted','orphaned','replacement_pending','blocked_nonce_conflict','superseded')),
    result_evidence BLOB REFERENCES l1_evidence(evidence_id)
) STRICT;
CREATE TABLE signer_lanes (
    lane_id BLOB PRIMARY KEY CHECK (length(lane_id) = 32),
    genesis_hash BLOB NOT NULL CHECK (length(genesis_hash) = 32),
    chain_id BLOB NOT NULL CHECK (length(chain_id) = 32),
    signer BLOB NOT NULL CHECK (length(signer) = 20),
    UNIQUE (genesis_hash, chain_id, signer)
) STRICT;
-- One intent can get a new nonce only after the previous slot is definitively
-- reconciled (e.g. finalized revert). Replacements stay in the SAME nonce slot.
CREATE TABLE nonce_slots (
    lane_id BLOB NOT NULL REFERENCES signer_lanes(lane_id),
    nonce INTEGER NOT NULL CHECK (nonce >= 0),
    intent_id BLOB NOT NULL REFERENCES submission_intents(intent_id),
    status TEXT NOT NULL CHECK (status IN
        ('unresolved','finalized_success','finalized_revert','external_consumed')),
    PRIMARY KEY (lane_id, nonce),
    UNIQUE (lane_id, nonce, intent_id)
) STRICT;
CREATE UNIQUE INDEX one_unresolved_slot_per_intent ON nonce_slots(intent_id)
    WHERE status = 'unresolved';
-- Persist BEFORE invoking the signer. Signers return signatures; they never
-- broadcast. Retry the same request ID/preimage after an ambiguous response.
CREATE TABLE signing_requests (
    request_id BLOB PRIMARY KEY CHECK (length(request_id) = 32),
    lane_id BLOB NOT NULL,
    nonce INTEGER NOT NULL,
    intent_id BLOB NOT NULL,
    unsigned_transaction BLOB NOT NULL, -- Exact typed preimage including fees.
    signing_digest BLOB NOT NULL CHECK (length(signing_digest) = 32),
    signer_key_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('prepared','invoked','response_saved','failed','superseded')),
    FOREIGN KEY (lane_id, nonce, intent_id) REFERENCES nonce_slots(lane_id, nonce, intent_id),
    UNIQUE (request_id, lane_id, nonce, intent_id)
) STRICT;
CREATE TABLE signed_attempts (
    tx_hash BLOB PRIMARY KEY CHECK (length(tx_hash) = 32),
    signing_request BLOB NOT NULL UNIQUE,
    lane_id BLOB NOT NULL,
    nonce INTEGER NOT NULL,
    intent_id BLOB NOT NULL,
    replaces_hash BLOB REFERENCES signed_attempts(tx_hash),
    signed_bytes BLOB NOT NULL,
    fee_parameters BLOB NOT NULL,
    included_evidence BLOB REFERENCES l1_evidence(evidence_id),
    FOREIGN KEY (signing_request, lane_id, nonce, intent_id)
        REFERENCES signing_requests(request_id, lane_id, nonce, intent_id)
) STRICT;

-- A freeze authenticates a root AND inbox tail/cursor. It can create rights
-- without an L2 transition/outbox leaf, so those rights have separate keys.
CREATE TABLE freezes (
    freeze_id BLOB PRIMARY KEY CHECK (length(freeze_id) = 32),
    evidence_id BLOB NOT NULL REFERENCES l1_evidence(evidence_id),
    checkpoint_id BLOB NOT NULL REFERENCES checkpoints(checkpoint_id),
    frozen_contract_state BLOB NOT NULL,
    retained_state_manifest BLOB NOT NULL
) STRICT;
CREATE TABLE frozen_rights (
    right_id BLOB PRIMARY KEY CHECK (length(right_id) = 32),
    freeze_id BLOB NOT NULL REFERENCES freezes(freeze_id),
    family TEXT NOT NULL CHECK (family IN ('account_escape','unconsumed_deposit_refund')),
    -- account: Move AccountAddress; refund: canonical fixed-width inbox index.
    selector BLOB NOT NULL CHECK (length(selector) = 32),
    beneficiary BLOB NOT NULL CHECK (length(beneficiary) = 32),
    amount_rao BLOB NOT NULL CHECK (length(amount_rao) = 16),
    claim_package BLOB NOT NULL,
    status TEXT NOT NULL CHECK (status IN
        ('claimable_finalized','claim_intent_saved','claim_included','claim_receipt_finalized','paid_finalized','spent_by_other')),
    claim_intent BLOB UNIQUE REFERENCES submission_intents(intent_id),
    receipt_evidence BLOB REFERENCES l1_evidence(evidence_id),
    accounting_reason TEXT,
    payout_evidence BLOB REFERENCES l1_evidence(evidence_id),
    UNIQUE (freeze_id, family, selector),
    CHECK (status != 'claim_receipt_finalized' OR receipt_evidence IS NOT NULL),
    CHECK (status NOT IN ('paid_finalized','spent_by_other') OR payout_evidence IS NOT NULL)
) STRICT;
CREATE TABLE broadcast_attempts (
    tx_hash BLOB NOT NULL REFERENCES signed_attempts(tx_hash),
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    timestamp_ms INTEGER NOT NULL CHECK (timestamp_ms >= 0),
    result TEXT NOT NULL CHECK (result IN ('pending','accepted','unknown','rejected')),
    diagnostic TEXT,
    PRIMARY KEY (tx_hash, ordinal)
) STRICT;

-- An obligation's intent can recur across superseded generations; only a
-- canonical accepted leaf can become claimable. Do not globally dedupe attempts.
CREATE TABLE withdrawals (
    generation INTEGER NOT NULL,
    height INTEGER NOT NULL,
    leaf_index INTEGER NOT NULL CHECK (leaf_index >= 0),
    obligation_intent BLOB NOT NULL CHECK (length(obligation_intent) = 32),
    beneficiary BLOB NOT NULL CHECK (length(beneficiary) = 32),
    amount_rao BLOB NOT NULL CHECK (length(amount_rao) = 16),
    kind TEXT NOT NULL CHECK (kind IN ('withdrawal','deposit_refund')),
    leaf_and_path BLOB NOT NULL,
    status TEXT NOT NULL CHECK (status IN
        ('executed_local','proven','claimable_finalized','claim_intent_saved',
         'claim_included','claim_receipt_finalized','paid_finalized','spent_by_other','superseded')),
    claim_intent BLOB REFERENCES submission_intents(intent_id),
    acceptance_evidence BLOB REFERENCES l1_evidence(evidence_id),
    receipt_evidence BLOB REFERENCES l1_evidence(evidence_id),
    accounting_reason TEXT,
    payout_evidence BLOB REFERENCES l1_evidence(evidence_id),
    PRIMARY KEY (generation, height, leaf_index),
    FOREIGN KEY (generation, height) REFERENCES transitions(generation, height),
    CHECK (status NOT IN ('claimable_finalized','claim_intent_saved','claim_included',
                         'claim_receipt_finalized','paid_finalized','spent_by_other') OR acceptance_evidence IS NOT NULL),
    CHECK (status != 'claim_receipt_finalized' OR receipt_evidence IS NOT NULL),
    CHECK (status NOT IN ('paid_finalized','spent_by_other') OR payout_evidence IS NOT NULL)
) STRICT;

CREATE TABLE audit_events (
    sequence INTEGER PRIMARY KEY CHECK (sequence >= 0),
    timestamp_ms INTEGER NOT NULL CHECK (timestamp_ms >= 0),
    entity_id BLOB NOT NULL,
    actor TEXT NOT NULL,
    event_type TEXT NOT NULL,
    canonical_details BLOB NOT NULL
) STRICT;

-- Transactions enforce the cross-table invariants omitted from SQL:
-- * generations.active == runtime.active_generation; heads extend checkpoint;
-- * finalized_checkpoint/canonical_state_head and transition disposition are
--   updated atomically with state on prefix promotion / speculative branch cut;
-- * transition digest/public bytes match child job, window context and parent;
-- * children are contiguous, their count matches the window, aggregate DAG exact;
-- * state + deltas + memberships + receipts + jobs + heads commit together;
-- * active membership spans finalized history AND the active speculative suffix;
-- * worker result CAS requires expected generation/job/fence and verified artifact;
-- * signed bytes decode to the immutable intent, signer, nonce and replacement;
-- * signing preimage persisted before key invocation; response persisted before send;
-- * claim intent expected_effect binds the exact right family/ID and beneficiary;
-- * finalized status requires authenticated ancestry, receipt and state evidence.
-- * receipt_evidence must be authenticated kind=receipt for this exact right;
--   payout_evidence authenticated kind=payout; acceptance binds authenticated
--   settlement receipt/state/finality. FKs enforce presence only. Repository
--   tests must reject wrong-kind/trust/block/right references before state CAS.
-- Read-only l1_views contain exact deposit/queue prefixes and refund/escape data;
-- a production migration may normalize these read projections without making
-- them a second source of truth. JMT node persistence may reuse the ledger store.
