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

The new design uses **one** canonical `ExecutionSpec` v1, encoded as BCS with
an explicit version and hashed with domain-separated SHA3-256. The
`open-deployments` workstream owns the outer schema, exact domain bytes,
encoding and version rules. They are not finalized here; this document does
not define a separate proving-work hash or wrap an old identity. The outer
spec binds at least the chain ID, genesis profile ID and root, full verifier
bytes, gas-schedule hash, fee profile, reserved set, witness limits,
proving-work section, publish precharge, DA and forced-queue parameters, and
exit windows. All values and semantics require explicit qualification.

A v3 vault immutably pins the accepted execution-spec hash. The guest commits
to that hash and the vault checks it. Native admission must use the same
validated spec and identity. Load the spec only from independently
authenticated and pinned configuration, recompute its hash, and compare it
with the vault's independent pin before use. A witness never supplies spec
values. Parent root and version are separately authenticated
batch context, not mutable spec values. Statements and envelopes must bind the
approved identity without relabeling legacy identities.

## One canonical spec

Use the single shared, versioned outer wire type and encoder/decoder owned by
`open-deployments` in native and guest. Construct the runtime meter only from
its validated proving-work section; do not maintain separate wire and runtime
coefficient tables. Explicitly review BCS, serialization and hashing dependencies
and guest impact. `ranvier-core` currently has no
external dependencies; its existing `proving_work::Spec` has no canonical
encoding or version. On the separate `feat/shared-batch-adapter` branch at
observed commit `5b6cf63`, `diagnostic_batch::DiagnosticBatchSpecV1` contains
caller-supplied diagnostic context and is not an authenticated policy. That
adapter is not present on this branch.

The proving-work section uses an explicit `Calibrated::Placeholder` or
`Calibrated::Value` representation for calibration-dependent parameters. A
spec containing any placeholder cannot be finalized or accepted as a qualified
profile. Exact representation and field order are coordinated with the outer
schema owner. No production calibration values or spec code are finalized here. The current
section schema and semantics version 1 are provisional and have not been pinned.
The former module-load fields were replaced before freeze by access and
first-use fields and their limits; this changes the provisional BCS bytes. Do
not apply this replacement to any pinned identity. Once frozen, changes require
an explicitly versioned schema and a newly pinned identity.

The work section must fix field order and widths and include:

* Every current `Weights` scalar: fixed batch, witness byte/row/node,
  transaction intrinsic, read and write base/byte, flat module access and
  module first-use base/byte,
  publish verification fixed/module-byte/function/dependency/imported-handle,
  and allocation-byte coefficient.
* Every bytecode and native kind and its weight; every precompile kind, its
  per-call cost and both per-transaction and per-batch call caps. Include the
  transaction and batch work limits, per-transaction module-access cap,
  module-name byte limit, and per-batch distinct first-use key cap. Kind IDs
  are stable `u32`; values and
  limits use `u64`. An absent kind is rejected, not assigned an implicit
  zero. Whether a zero weight is allowed is an explicit profile decision.
* Versioned definitions of event meanings and cardinality, logical size and
  structural counts, kind mappings, input and allocation size bounds, checked
  arithmetic, rounding, overflow, exhaustion and failure behavior, transaction
  and batch attribution, cache-independent shared work, rollback and replay,
  and any fee conversion and distribution behavior that the profile enables.
  Commit to actual parameters as well as the version naming each rule.
* The publish precharge parameters and their relationship to the outer spec's
  full verifier bytes and verifier identity, including full verification and
  the equal finite per-function and per-module limits required by the proposed
  precharge. Include all other feature inputs that affect execution in the
  canonical outer spec. The publish charge is non-refundable and structural;
  it is not a measurement of verifier cycles.

Represent each kind table as a BCS sequence of entries strictly increasing by
numeric kind ID. Reject duplicates, out-of-order entries, unknown versions,
unsupported kinds and semantics, malformed or trailing bytes, and
noncanonical encodings. Numeric ordering is specified explicitly; do not rely
on serialized little-endian bytes to sort as integers. Define total encoded
size and table-length bounds in the profile. Independently pin bootstrap byte,
count, nesting and allocation hard caps before decoding any untrusted input;
a spec cannot establish its own decoding limits. Check declared lengths
against those caps and the remaining input bytes before reserving a `Vec` or
other allocation. No platform-sized `usize` appears in the wire schema. Keep
module-name limits in `u64` and compare a checked `u64` conversion of actual
name length; do not make spec validity depend on host pointer width. Bind any
identifier length restriction to the actual pinned deserializer configuration;
the upstream current and legacy limits differ. Hash exactly the validated
canonical bytes.

## Integration and migration

First implement encoding, validation and hash parity using explicitly
synthetic test-only values. Then qualify a complete profile and its trusted
anchor after calibration and adversarial review. No production values or
implicit defaults are introduced in this step. A shared hash alone does not
supply bounded parsing, deterministic event attribution, precharges, VM hooks,
fee behavior, rollback, or budget enforcement. These must be implemented and
verified separately. Charge attribution must not depend on process-local
cache hits or misses.

Introducing the new ExecutionSpec v1 requires explicit native and guest
rollout, a new guest artifact and verifier key where applicable, an independently pinned receiving
configuration, and migration rules. Never change pins in place or relabel an
ever-funded instance, even if it is currently empty. Use a newly pinned domain
and opt-in migration that preserves old exits. Preserve historical v1
validation; do not relabel old envelopes or statements. Specify any governance
transition and re-verification separately.

## Test plan

Publish synthetic BCS and SHA3 vectors with an independent encoder. Verify
native and guest produce identical bytes, IDs, event charges and outcomes.
Mutate every coefficient, limit, kind entry, rule version, verifier
configuration, outer identity fields and every placeholder/value distinction
and confirm commitment changes. Test that finalization rejects any placeholder.
Test strict
sorting, duplicate and missing kinds, unknown versions, oversized lengths,
noncanonical or trailing bytes, conversion and arithmetic overflow, exact
caps, and independently pinned ID mismatch. Exercise omitted or duplicated
events, failed verification, cache-state independence, batch splitting,
rollback and replay. Keep frozen v1 vectors unchanged and test that old
statements cannot be accepted under the new identity. Synthetic vectors test
encoding and behavior; they do not calibrate a fee or prove a resource bound.
