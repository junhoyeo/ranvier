# Forced queue v3: prototype, not deployable

This is an independent L1 component, not an integrated forced-inclusion path.
An abstract acceptance component exercises anchor, FIFO, DA and escape-trigger
checks through an internal-only acceptance helper, but has no concrete
production verifier, settlement transition, escape redemption or guest
integration. The final vault must invoke it inside a single atomic settlement
entrypoint and bind the canonical state/head transition and anti-replay context,
including for an empty forced prefix. Parameter values are not calibrated.
Acceptance requires a direct code-free sender (`msg.sender == tx.origin` and
`msg.sender.code.length == 0`) and binds the digest of the submitted calldata.
The target chain's EOA and delegated-code semantics and historical transaction
calldata availability must be independently qualified; the guard is not itself
proof of DA. Full-envelope event publication was not selected. Do not
deploy or merge as a complete escape path. The 7200-block deadline is a proposal,
not a liveness proof.

## Reservation

Every non-empty opaque signed byte string reserves the immutable maximum
per-transaction execution work plus fixed overhead plus an immutable per-byte
work term based on its exact length. The immutable fee per unit of reserved
work covers this maximum. Enqueue deposits the L1 fee into the queue. On accepted
consumption, the queue atomically credits the submitter for each consumed entry,
including Keep or Discard. After escape, anyone can credit the original enqueuer
with a refund for an unconsumed entry; the recipient cannot be redirected. Credits survive escape and use pull
withdrawals; there is no treasury sweep. These L1 liabilities are separate from
Tao principal. Full integration and fee economics remain unqualified.
Outstanding work and bytes each have an immutable
half-batch cap, with independent per-block caps. Fees and all resource limits
require calibration against a pinned proving specification before deployment.
The queue neither parses signed transactions nor accepts a relayer's work limit.

## Required integration

- The guest must bind exact queue bytes and re-verify outcomes, including
  signatures where applicable. The proposed batch cost uses the canonical gas
  used by Kept transactions, not a separate guest proving meter. An Aptos
  `OUT_OF_GAS` retains ordinary Keep semantics; an over-budget batch is invalid,
  not a synthetic charged OOG. Overflow fails closed. Host prover failure or
  timeout must never become a charged Keep. Test relaying, tampering, state
  preservation, and signed gas semantics in the integrated guest.
- The paired vault must verify a proof binding the exact FIFO start, end and
  domain-bound prefix commitment before calling `consume`; authorization by
  address alone is not proof verification. Deadline enforcement and liveness
  must be implemented and tested; storing a deadline does not enforce it.
- Only legacy Ed25519 or `SingleSender{AccountAuthenticator::Ed25519}` without
  a fee payer may be a forced Keep; both are the same single-signer kind. Any
  other authenticator, including a sponsored transaction, is a separate
  proof-bound forced Discard: charge `D_discard + B * signed_bytes`, consume the
  cursor and leave the state root unchanged. Ordinary-only sponsored Ed25519 is
  `FeePayer` with an Ed25519 sender and payer and exactly zero secondary
  signers. In schema v5, `AuthKind` assigns `SingleEd25519 = 0` and
  `FeePayerEd25519 = 1`, with provisional authentication allowances `A` and
  `3A`, respectively, in addition to the other cost terms. Other authenticators
  are rejected as ordinary transactions. A shape classifier does not verify a
  signature or authenticate queue provenance. The guest must enforce these
  rules; this queue treats bytes as opaque and does not implement authentication
  or outcome classification. `D_discard` remains a calibration placeholder.
- For allowed forced Keeps, ordinary Aptos execution semantics apply. Kept success, Move
  abort, and `OUT_OF_GAS` run the normal L2 epilogue, including gas payment,
  sequence advancement, and applicable state-root writes. A forced `Discard`
  (such as an invalid signature, expired transaction, invalid sequence, or
  inability to fund gas) is a separate proof-bound consumed-item outcome, not
  an ordinary sealed transaction. The guest re-verifies the discard reason,
  advances the cursor, and charges the work to the forced reservation; the
  state root remains unchanged. `Retry` is invalid. Ordinary `Discard` never
  enters the sealed batch. The L1 reservation fee is separate from L2 gas and
  never replaces it; there is no zero-fee execution path. These semantics are
  required but not implemented by this component.
- The owner-selected, uncalibrated model in
  [`docs/design/PROVING-COST-BOUND.md` at #218 commit `fec8a3e`](https://github.com/junhoyeo/ranvier/blob/fec8a3e/docs/design/PROVING-COST-BOUND.md)
  charges one consumed-item sum: `F + W * total_batch_witness_bytes` plus
  `A[auth_kind] + B * signed_bytes + C * gas_used` for each Keep and
  `D_discard + B * signed_bytes` for each forced Discard. The proposed forced
  liveness inequality is `F + W * max_batch_witness_bytes + K *
  (B * max_tx_bytes + max(D_discard, A_max + C * max_forced_gas_limit)) <=
  batch_budget`. `K` counts both forced Keeps and Discards. The pinned
  `max_forced_gas_limit` bounds the Keep branch; it is neither decoded nor
  charged for malformed Discard. Forced Keep queue membership, prefix, and
  cursor work must be covered by the existing `F`/`W`/`B`/`A` terms, including
  queue proof bytes where `W` applies. The mandatory first
  `min(K, number_due)` authenticated queue items must be included in the full
  contiguous proved prefix before ordinary transactions. Early consumption may
  add items up to the total `K` cap, but only if they were enqueued by the
  anchor. The guest verifies the full prefix. `W` covers the
  entire canonical sealed witness, including forced Discard rows and staged
  modules read from authenticated parent state; no per-item attribution or `S`
  term applies. Overlay-generated code requires `B`/`C` coverage or a cap.
  Integration must pin units, caps and checked overflow behavior and account
  for mandatory deposits and system work. All bounds and coefficients need
  calibration. This prototype's reservation is not established sound.
- The guest must prove the DA digest, forced range `(from, to]`, accumulator at
  `to`, and the L1 snapshot/block anchor. The vault independently checks the
  anchor is no more than `N` L1 blocks old, that the accumulator equals its
  stored value at `to`, and that the accepted cursor continues from `from`.
  The anchor is an L1 block number strictly less than the current block, with
  `current_block - anchor_block <= N`, and no earlier than the last accepted
  anchor stored by the vault. Equality with the current block is rejected so
  the inclusive anchor-block cutoff cannot miss later enqueues in that block.
  Entries have zero-based index `i`. The vault computes `due_at_anchor` as
  the count of entries for which `enqueue_block[i] + delay <= anchor`. Cursors
  are checkpoint counts: the batch commits `(from, to]`, meaning entries
  `i = from..to-1`. Let `m = min(K, max(0, due_at_anchor - from))` and
  `n = to - from`; require `m <= n <= K`. Early entries at or beyond the due
  prefix are allowed only when `enqueue_block[i] <= anchor`; post-anchor
  enqueues are excluded. The anchor cutoff includes all entries enqueued in
  blocks up to and including the anchor block; entries in the same block retain
  queue-index order. `acc[j]` is the accumulator after `j` enqueues: the
  guest commits `acc[to]`, and the vault compares it to the stored value. The
  submitted DA must match the same proof. The guest proves the successor cursor;
  only the paired vault advances the L1 cursor after proof admission. The
  abstract component implements these checks against a provisional public-values
  encoding; no concrete guest schema or verifier is supplied.
- While the anchored due backlog is at least `K`, qualified accepted batches
  consume at least `K` items each. L1 has a per-block admission cap and a
  per-item fee; the arrival rate must be sized below `K` per qualified batch
  interval. This does not guarantee batches will be available. If the oldest
  entry remains unconsumed and the current block is strictly greater than
  `enqueue block + delay + N + grace`, acceptance is blocked and escape can be
  triggered permissionlessly, closing new enqueues. `N` must be at least the qualified proving latency. `N`,
  grace, rates and qualified interval are uncalibrated placeholders. The abstract
  component tests the escape trigger but implements no redemption, and cannot
  establish rate or liveness claims. Full integration tests must cover due exactly at the anchor and one block before
  due, early consumption, post-anchor enqueue rejection, `n > K`, `n < m`,
  cursor-ahead clamping, current-block-equal, future, stale and regressing
  anchors, same-block index order and cutoff, more than `K` due entries, and the exact
  deadline-plus-`N`-plus-grace escape boundary.

No guest, vault, or v2 behavior is modified by this component.
