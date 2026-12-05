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
  `max_gas_amount` and the same pinned per-transaction proving maximum. Proving
  budget exhaustion is `OUT_OF_GAS` (Keep). Test relaying, tampering, state
  preservation, and the signed budget in the integrated guest.
- The paired vault must verify a proof binding the exact FIFO start, end and
  domain-bound prefix commitment before calling `consume`; authorization by
  address alone is not proof verification. Deadline enforcement and liveness
  must be implemented and tested; storing a deadline does not enforce it.
- Guest execution must record and consume forced `Discard` entries with an
  unchanged state root. `Retry` is invalid. Ordinary sealed `Discard` is
  invalid. These semantics are not implemented here.

No guest, vault, or v2 behavior is modified by this component.
