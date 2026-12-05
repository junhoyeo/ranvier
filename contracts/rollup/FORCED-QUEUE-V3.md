# Forced queue v3: blocked component

This is not deployable. `enqueue` always reverts. The cursor and checkpoint
code is not an integrated forced-inclusion mechanism and has no liveness
property until admission, proof verification, and deadline enforcement exist.
The current constructor parameters are placeholders, not calibrated values.

## Required before enabling admission

- Specify and implement canonical Aptos BCS signed transaction decoding on L1.
  Pin the accepted payload and authentication variants. Reject unsupported,
  malformed, non-canonical and truncated inputs. Never take the gas maximum
  from relayer metadata.
- Define and calibrate a pinned conservative proving-work function of signed
  `max_gas_amount` and the exact signed transaction size. Reserve that amount
  plus fixed witness and DA overhead, enforce per-transaction, per-block and
  outstanding half-batch caps, and charge a fee covering the maximum.
- The guest must verify the exact signed bytes and signature, derive the same
  reservation under the same specification, and enforce the signed budget.
  Proving-budget exhaustion is `OUT_OF_GAS` (Keep). Tests must cover relaying,
  tampering, signature/state preservation, caps, and canonical encoding.
- The paired vault must verify a proof binding the exact FIFO start, end and
  domain-bound prefix commitment before calling `consume`; authorization by
  address alone is not proof verification. Add independent prefix-fold vectors
  and end-to-end negative tests. Deadline enforcement and liveness must be
  implemented and tested; storing a deadline does not enforce it.
- Guest execution must record and consume forced `Discard` entries with an
  unchanged state root. `Retry` is invalid. Ordinary sealed `Discard` is
  invalid. These semantics are not implemented here.

No guest, vault, or v2 behavior is modified by this component.
