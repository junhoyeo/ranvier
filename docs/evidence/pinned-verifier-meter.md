<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Pinned Aptos verifier meter: source observations and design questions

This note describes source inspection, not a measurement or a deployed
proving-work policy. The pinned Aptos revision is
`e33e3c1b9e8c4780b488df66fed58ee990de8b16`. Line references below are relative
to that revision's `third_party/move/move-bytecode-verifier/src/` unless a
different path is named. No build or execution was performed for this note.

## Observed meter behavior

* `verifier.rs:35–53` defines `VerifierConfig`, including optional `u128`
  per-function and per-module meter limits. In `meter.rs:109–121`, however,
  `BoundMeter::new` initializes **both** the module and function bounds from
  `max_per_fun_meter_units`. It does not initialize the module bound from
  `max_per_mod_meter_units`. The latter field is therefore not, by itself, the
  bound applied by this constructor. Correcting the constructor would change
  the pinned verifier's behavior and requires a separately qualified change.
* `meter.rs:90–105` accumulates units only when that scope's maximum is
  `Some`. It uses saturating addition and rejects an addition above the maximum
  without storing that addition. When the maximum is `u128::MAX`, saturation
  can hide arithmetic overflow instead of exceeding the maximum.
  `meter.rs:80–83` transfers through an `f32` conversion. Reported module units consequently follow that conversion's
  rounding, rather than necessarily equaling a mathematical sum of raw units.
* `code_unit_verifier.rs:38–75` constructs its `BoundMeter` inside a private
  implementation and invokes function verification. The function scope is
  entered at `code_unit_verifier.rs:125–130`; successful non-native function
  verification transfers function units into the module scope at
  `code_unit_verifier.rs:164–176`. An early failure can occur before that
  transfer. The meter's bounds and getter are private (`meter.rs:62–70`,
  `125–131`), and it exposes no public unit-total accessor.
* `verify_module_with_config` returns `VMResult<()>`, not meter usage, and
  invokes several passes before and after code-unit verification
  (`verifier.rs:134–173`). When `verify_nothing()` is set, it returns success
  before any pass or meter runs. It catches unwinding verifier panics and
  converts them into a verifier invariant error; it cannot catch a process
  abort or restore VM state after one. There is no public meter argument to this
  entry point. The runtime calls it on a local verification cache miss, followed by
  `check_natives` and cache insertion (`patches/move-vm-runtime/src/storage/
  environment.rs:178–201` in this repository).

The module-scope total is a counter for the metered code-unit verifier, not a
measurement of all verification work or proving cycles. It omits work outside
that counter, including other verifier passes, module deserialization, native
checks, and dependency linking. A successful counter value is not evidence of
a complete bound on elapsed time or proving cost. Cache hits and misses also
change whether local verification runs.

## Proposed policy and integration questions

The revised policy is a non-refundable precharge before verification: a fixed
worst-case per-module charge based on the pinned effective
`max_per_fun_meter_units`, plus spec-defined per-byte, per-function,
per-dependency, and per-handle terms. No verifier patch or actual-used-unit
refund is proposed. The inert `crates/ranvier-core/src/proving_work.rs` meter now
models a caller-supplied `PublishVerification` arithmetic event and applies its
transaction and batch caps. It does not enforce recording before verification,
attribute events, bind the spec to the actual verifier configuration, or handle
rollback of external work. The coefficients are uncalibrated and do not measure
proving cost. Integration needs the following safeguards and decisions:

1. Bind the coefficients and both limits to an externally approved, versioned
   spec and the actual runtime verifier configuration. Require finite,
   representable function and module limits, with function limit no greater
   than module limit, and require full verification rather than
   `verify_nothing()`. Address the `u128::MAX` saturation boundary, for example
   by excluding that sentinel from approved limits. **This inequality alone
   does not prevent a constructor fix from raising the effective module cap:**
   if the module limit is greater than the function limit, switching the
   constructor to the module limit raises that cap. Preserving the present cap
   across such a fix requires equality or separately qualifying and binding the
   changed effective cap.
2. Compute the fixed and size-dependent terms with checked conversions,
   multiplication, and addition. Check transaction and batch caps before
   committing either total. If the precharge fails, do not start verification.
   Once accepted, retain the full charge on success, verifier failure, or early
   return. There is no settlement or refund based on reported verifier units.
3. Define exactly which authenticated module bytes and structural counts are
   charged, how they are obtained, and what work is allowed before admission.
   The charge coefficients need independent justification. The verifier's
   meter does not cover all passes, deserialization, native checks, dependency
   linking, elapsed time, or proving cycles; the proposed terms do not by
   themselves prove a bound for any of these.
4. Keep attempt-resource accounting distinct from transactional state rollback.
   If a failed or discarded execution rolls back both VM effects and its work
   charge, repeated attempts can consume resources without retaining a charge.
   Batch splitting, replay, cache reuse, concurrency, and proof failure need
   explicit policy. Never derive consensus charges from process-local cache
   hits or misses; define attribution from the authenticated parent state and
   the spec-defined in-batch execution. Do not silently replace a consensus VM
   result with an accounting result.

## Future verification

Before integration, exercise valid, invalid, and panic-converted inputs, early
and late failures, finite and absent limits, `verify_nothing()`, the
`u128::MAX` saturation boundary, and the constructor mismatch. Test all
structural count definitions, checked conversions and arithmetic, exact
transaction and batch caps, precharge rejection before verifier invocation,
non-refundable charges on both success and failure, and replay or rollback
behavior. Verify attribution independently of process-local cache state, and
check native and guest paths separately. Any verifier upgrade or constructor
fix requires compatibility analysis and fresh qualification. These tests are
future work; this note makes no claim that they have passed.
