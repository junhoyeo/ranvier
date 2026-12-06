# Forced queue v3: prototype, not deployable

This is an independent L1 component, not an integrated forced-inclusion path.
The paired proof-verifying vault, guest integration, deadline enforcement and
calibrated parameter values do not yet exist. Do not deploy or merge as a
complete escape path. The 7200-block deadline is a proposal, not a liveness proof.

## Reservation

Every non-empty opaque signed byte string reserves the immutable maximum
per-transaction execution work plus fixed overhead plus an immutable per-byte
work term based on its exact length. The immutable fee per unit of reserved
work covers this maximum. Fees are prepaid and withdrawable by the paired vault
before consumption; they are not escrowed pending execution or refunded.
Outstanding work and bytes each have an immutable
half-batch cap, with independent per-block caps. Fees and all resource limits
require calibration against a pinned proving specification before deployment.
The queue neither parses signed transactions nor accepts a relayer's work limit.

## Required integration

- The guest must verify the exact signed bytes and signature, enforce signed
  `max_gas_amount` and the same pinned per-transaction proving maximum. After
  valid authentication and prologue, exhaustion of the deterministic guest
  proving meter is `OUT_OF_GAS` (Keep). Decode, authentication, outcome
  recording, and epilogue work require separately bounded budgets. A host prover
  failure or timeout must never become a charged Keep. Test relaying, tampering,
  state preservation, and the signed budget in the integrated guest.
- The paired vault must verify a proof binding the exact FIFO start, end and
  domain-bound prefix commitment before calling `consume`; authorization by
  address alone is not proof verification. Deadline enforcement and liveness
  must be implemented and tested; storing a deadline does not enforce it.
- Forced entries use ordinary Aptos execution semantics. Kept success, Move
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
- The work bound uses total sealed batch witness bytes, not per-transaction
  witness attribution. The proposed forced-coverage inequality is
  `F + W * max_batch_witness + K * (A_max + B * max_tx_bytes + C * gas_limit)
  <= budget`. `W` covers authenticated parent-witness staged-module bytes;
  there is no separate `S` term. `K` includes attempted forced entries that
  produce `Discard`, and the total witness bound includes their witness rows.
  In-batch-generated overlay code must be bounded by `B` and `C` or an explicit
  cap. Integration must pin units, caps, and checked overflow behavior, and
  account for mandatory deposits and system work in the batch budget. All
  bounds and coefficients need calibration. This prototype's reservation is
  not established sound under that model.
- The guest must prove the successor cursor as part of the transition. Only the
  paired vault may update the L1 cursor after verifying that proof; the guest
  does not update L1 state directly.

No guest, vault, or v2 behavior is modified by this component.
