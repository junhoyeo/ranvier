<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Canonical proving-work spec binding

This is a design for a future qualified execution profile, not a deployed
policy. No production weights, limits, fee values, or safe proving bounds are
selected. A commitment to a spec does not implement its meter or establish its
safety.

## Identity and authority

Existing identities are profile-specific: the test Tao profile computes its
own execution-spec v1 hash in `crates/ranvier-aptos-executor/src/profile.rs`;
chain83 local has a different domain and tuple in
`crates/ranvier-aptos-executor/src/wire/chain83_local.rs`; chain184 payment
uses a fixed identity in `crates/ranvier-aptos-executor/src/wire/chain184_envelope.rs`.
Do not reinterpret or change those frozen v1 identities.

For a new profile version, use SHA3-256 and canonical BCS:

```text
work_id = SHA3-256("ranvier/proving-work-spec/v1\0" || BCS(work_spec))
execution_id = SHA3-256("ranvier/<profile>/execution-spec/v2\0" ||
                        BCS((2u32, base_execution_id: [u8; 32],
                             work_id: [u8; 32])))
```

`<profile>` is a fixed, published profile name, never witness-selected. The
base ID is the independently pinned legacy profile identity or another
explicitly qualified base identity. Publish the exact domain bytes and BCS
schema for each profile. Fixed digest bytes in the new tuple do not change the
existing v1 preimage's string encoding. A new profile must also commit to any
adapter or policy version not already covered by the base or work spec.

The receiving instance must independently pin the accepted execution ID. A
caller or witness may provide spec bytes only as data: decode them, recompute
the ID, and compare it with the independent pin before using the spec. A
self-consistent witness and its self-declared hash are not authority. Parent
root and version are separately authenticated batch context, not mutable spec
values. Statements, envelopes, native admission, guest execution and the
receiving verifier must agree on the approved identity.

## One canonical spec

Define a single shared, versioned wire type and encoder/decoder used by native
and guest; construct the runtime meter only from the validated decoded object.
Do not maintain separate wire and runtime coefficient tables. Place this in a
shared crate used by both paths and explicitly review any BCS, serialization,
and hashing dependencies and guest impact. `ranvier-core` currently has no
external dependencies; its existing `proving_work::Spec` has no canonical
encoding or version. On the separate `feat/shared-batch-adapter` branch at
observed commit `5b6cf63`, `diagnostic_batch::DiagnosticBatchSpecV1` contains
caller-supplied diagnostic context and is not an authenticated policy. That
adapter is not present on this branch.

The v1 work-spec schema must fix field order and widths and include:

* Every current `Weights` scalar: fixed batch, witness byte/row/node,
  transaction intrinsic, read and write base/byte, module load base/byte,
  publish verification fixed/module-byte/function/dependency/imported-handle,
  and allocation unit.
* Every bytecode and native kind and its weight; every precompile kind, its
  per-call cost and both per-transaction and per-batch call caps. Include the
  transaction and batch work limits. Kind IDs are stable `u32`; values and
  limits use `u64`. An absent kind is rejected, not assigned an implicit
  zero. Whether a zero weight is allowed is an explicit profile decision.
* Versioned definitions of event meanings and cardinality, logical size and
  structural counts, kind mappings, input and allocation size bounds, checked
  arithmetic, rounding, overflow, exhaustion and failure behavior, transaction
  and batch attribution, cache-independent shared work, rollback and replay,
  and any fee conversion and distribution behavior that the profile enables.
  Commit to actual parameters as well as the version naming each rule.
* The approved verifier identity and actual verifier-configuration commitment,
  including full verification and the equal finite per-function and per-module
  limits required by the proposed publish precharge. Include all other
  verifier and feature inputs that affect execution. The publish charge is
  non-refundable and structural; it is not a measurement of verifier cycles.

Represent each kind table as a BCS sequence of entries strictly increasing by
numeric kind ID. Reject duplicates, out-of-order entries, unknown versions,
unsupported kinds and semantics, malformed or trailing bytes, and
noncanonical encodings. Numeric ordering is specified explicitly; do not rely
on serialized little-endian bytes to sort as integers. Define total encoded
size and table-length bounds in the profile. Independently pin bootstrap byte,
count, nesting and allocation hard caps before decoding witness-supplied spec
bytes; a spec cannot establish its own decoding limits. Check declared lengths
against those caps and the remaining input bytes before reserving a `Vec` or
other allocation. No platform-sized `usize` appears in the wire schema. Hash
exactly the validated canonical bytes.

## Integration and migration

First implement encoding, validation and hash parity using explicitly
synthetic test-only values. Then qualify a complete profile and its trusted
anchor after calibration and adversarial review. No production values or
implicit defaults are introduced in this step. A shared hash alone does not
supply bounded parsing, deterministic event attribution, precharges, VM hooks,
fee behavior, rollback, or budget enforcement. These must be implemented and
verified separately. Charge attribution must not depend on process-local
cache hits or misses.

Introducing v2 requires explicit native and guest rollout, a new guest
artifact and verifier key where applicable, an independently pinned receiving
configuration, and migration rules. Never change pins in place or relabel an
ever-funded instance, even if it is currently empty. Use a newly pinned domain
and opt-in migration that preserves old exits. Preserve historical v1
validation; do not relabel old envelopes or statements. Specify any governance
transition and re-verification separately.

## Test plan

Publish synthetic BCS and SHA3 vectors with an independent encoder. Verify
native and guest produce identical bytes, IDs, event charges and outcomes.
Mutate every coefficient, limit, kind entry, rule version, verifier
configuration and base identity and confirm commitment changes. Test strict
sorting, duplicate and missing kinds, unknown versions, oversized lengths,
noncanonical or trailing bytes, conversion and arithmetic overflow, exact
caps, and independently pinned ID mismatch. Exercise omitted or duplicated
events, failed verification, cache-state independence, batch splitting,
rollback and replay. Keep frozen v1 vectors unchanged and test that old
statements cannot be accepted under the new identity. Synthetic vectors test
encoding and behavior; they do not calibrate a fee or prove a resource bound.
