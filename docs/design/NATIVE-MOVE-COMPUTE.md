<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Native Move compute: scratch design

Status: source/design only. No runtime or framework change is approved. Base:
Ranvier `35b02cba`, Aptos `e33e3c1b9e8c4780b488df66fed58ee990de8b16`.
The owner selected verify-once-at-deployment. The generic authenticated-module
warm-up and config binding are being designed in `docs/design/VERIFY-ONCE.md`
on the separate implementation branch; native math is not the first priority. CLMM 0/2-tick Rust samples show approximately
70% verifier-inclusive stacks, but this is not an exclusive attribution or
proof of the achievable gain. Interpreter-inclusive shares of 83.18%/84.32%
overlap verification/loading; they are not math shares. The sample has no
Move function attribution. Reprofile *after* warm-up, using identical inputs.

The same pre-warm-up 0/2-tick profiles have these partial, mutually exclusive
symbol leaves, as percentages of total samples: `U256::checked_mul`
0.0368%/0.0379%; `Frame::execute_code` 1.197%/1.787%; runtime type-check
owners 1.215%/1.890%; gas-charge owners 0.799%/1.171%;
`RandomState::hash_one<&u16>` 15.545%/14.790%; and `memcpy` 6.158%/5.963%.
All exact `hash_one<&u16>` leaf samples have verifier/borrow-graph ancestors;
this is observed caller context, not a measured removable share. These are
symbol leaves, not complete category costs: inlined and generic
work is unassigned and Move functions are not identified. In these samples,
arithmetic natives look low-value compared with the warm-up investigation;
re-rank after measuring the warmed guest rather than extrapolating from them.

## Ranked plan and estimates

This ordering is an investigation priority, not a measured speedup ranking.

1. Complete state-root-authenticated warm-up and rerun 0/1/2-tick cases; the
   sibling experiment owns this work. Measure verifier calls, misses and
   inclusive/exclusive cycles. Preserve identity, verification configuration,
   dependency checks, upgrades and deterministic gas behavior. Never trust
   unauthenticated module bytes or stale verification across roots/configs.
2. Add scratch-only Move-aware attribution based on the #187 Move-frame
   diagnostic: count executed opcodes and invocations by module/function, with
   guest cycle markers at function/category boundaries where feasible. Separate
   exclusive/inclusive, avoid double counting and quantify probe overhead with
   an uninstrumented ELF. Count verifier/loading separately. Repeat for CLMM,
   then an actual Aave lending fixture and an AA fixture when available. Pin
   ELF, state root, transactions, feature/gas configuration and counters.
3. Investigate generic interpreter improvements with exact gas and output parity
   (below), ranked by the measured post-warm-up cost. Run one change at a time.
4. Only if generic primitives remain dominant, prototype a general math API;
   each native needs equivalence and gas qualification. Domain-specific tick
   or swap natives are a later option only if generic primitives do not suffice
   and the profile justifies their larger semantic/consensus surface.

**Estimated savings for CLMM and Aave: unknown, not zero.** Neither a
post-warm-up partition nor an Aave profile is available. Existing inclusive
samples cannot be converted into a sound percentage or applied to Aave.
Report measured per-change delta in cycles and PGU, including confidence and
all other outputs, rather than a fabricated savings estimate. The supplied
pre-warm-up CLMM 129.7M/139.8M/142.8M cycle 0/1/2 baseline is historical;
obtain a matched post-warm-up baseline before sizing layers A and B.

## Verify on publication: warm-up soundness obligations

The intended model is to verify a module when it enters state, rather than
reverify it on each load. This is a conditional induction over authenticated,
predecessor-chained transitions, not a claim that any arbitrary state root is
safe to warm:

* **Base:** the pinned genesis root commits to its exact modules, and genesis
  construction fully verified those modules under the bound verifier config.
  Record and independently check this provenance; a root alone does not prove
  verification occurred.
* **Step:** the vault accepts only proofs chained from its zero boundary and
  the authenticated predecessor. In every accepted transition, module bytes
  can enter or change state only through a publication path whose full
  verification is performed inside that proof. The current guest rejects module
  writes entirely, which is safe but does not implement future publication.
  Deletions and module upgrades must obey the same authenticated state and
  dependency/linkage rules; a host-supplied cache is not provenance.
* **Configuration:** the execution specification must bind the exact verifier
  configuration and relevant VM/verifier semantics. A module verified under an
  earlier configuration cannot simply be treated as verified under a new one.
  On a change, either reverify all affected modules in a proven transition, or
  exclude modules lacking compatible provenance from warm-up and verify on
  load. Pin native node and guest identically and prove the actual binding.

Under these premises, induction establishes that every module in an admitted
parent state was verified for its applicable configuration. Warm-up may reuse
that fact only for exact authenticated bytes and the matching dependency and
configuration context. The implementation must also preserve loader checks,
cache invalidation, publication-time behavior, VM gas and observable failure
ordering; verification history alone does not establish those properties.

Tests must reject an unverified module write, a broken or wrong-genesis proof
chain, stale or mismatched configuration/provenance, modified module bytes,
and incompatible upgrade/dependency caches. Exercise the actual current
module-write rejection, plus a fully verified in-proof publish if that path is
later implemented. Compare warm and cold native/guest execution, including
failures and gas, across state roots and module upgrades. A proof-chain or
configuration assumption that is not implemented and tested blocks adoption.

## A. Interpreter investigation (no Move API change)

The pinned VM sources are `third_party/move/move-vm/runtime/src` and
`aptos-move/aptos-vm-environment/src/prod_configs.rs`. Evaluate these as
independent categories; instrumentation must distinguish their costs:

| Category | Candidate and constraint |
| --- | --- |
| Dispatch | Inspect opcode loop and branch/code layout; count opcode distribution and cycle cost. Specializing or batching must preserve instruction and abort order, metering, trace and debugger semantics. No proven safe configuration switch identified. |
| Per-instruction gas | Inspect meter calls and implementation; optimize accounting only if every charge, overflow and out-of-gas boundary remains identical, including failed instructions and dynamic charges. Disabling metering or summing a block at the end is not equivalent. No safe switch identified. |
| Runtime checks | `aptos_prod_vm_config` calls `get_paranoid_type_checks`, whose unset default is **true** (despite generic `VMConfig::default()` being false). `set_paranoid_type_checks` is a process-global `OnceCell`, ignores subsequent sets; never assume effective configuration without recording it. `optimize_trusted_code` is driven by the trusted-code feature, and the interpreter has full/untrusted-only/no-check implementations. Verify actual features, trusted code classification, native returns and verifier guarantees. Disabling checks weakens defense against verifier/native bugs and can change failure outcomes; it is not presumed equivalent or approved. Process-global initialization and node/guest configuration must be bound and audited. |
| Stack/locals copies | Profile value `copy`, `move`, reference and allocation paths. Avoid copies only if aliasing, reference safety, resource ownership, depth and gas remain identical. No known equivalent config. |
| Call frames | Profile call setup, generic type substitution and cache hit rates. VM config offers feature-controlled function caches and lazy loading; record current effective settings and verify dependency invalidation, metering and failure order before changing. No assumed win. |
| u128/u256 arithmetic | Count arithmetic opcodes by width and their actual implementation costs; an improved limb implementation must match checked overflow, shifts, cast, division errors and metering for every input. |
| Struct/vector operations | Inspect allocation/copy/layout/cache costs and dynamic gas; layout caches have a production config setter and upstream comment claims equivalent behavior, but current production default is false. Determine effective setting and identity/invalidation before an A/B. No change to value/reference semantics. |

Both node and guest must run matching effective VM config and code; bind them
in execution identity. The upstream OnceCell setter is not a product feature
flag or rollout control. Do not remove safety checks simply because valid
bytecode normally passes them. No A/B build until explicitly resumed.

## B. General math native API candidates

Expose primitive types in a general `0x1::ranvier_math` framework module.
Provide explicit contracts, not one ambiguous `mul_div`:

* Full-width u128 x u128 -> u256 intermediate and u256 x u256 -> u512
  intermediate, with floor/ceil and checked narrowing; separate APIs preserving
  Move's checked *intermediate* semantics where a caller depends on it.
  Full-width 512-bit results must never be substituted for overflowing u256
  expressions without the original preconditions and error mapping.
* Explicit `mul_shr`, `mul_shl_div`, integer square root (floor), `msb`/`log2`
  with defined zero behavior, and checked integer `pow`. Bound work and charge
  for its worst case. Each shift, intermediate, result width and overflow must
  be specified. Aave's `pow` squares the base even in the last iteration;
  removing that operation can suppress a real overflow.
* Generic fixed-point scaled multiply/divide for Q64.64, Q96, wad (10^18),
  ray (10^27), and percentage (10,000), with floor, ceil and half-up variants.
  Naming must distinguish binary scale from decimal scale; rounding occurs at
  the exact source operation and original intermediate overflow checks remain.
  Q96 and square root are candidates, not demonstrated hotspots in either
  inspected workload.

Source inventory: `move-packages/ranvier-clmm/sources/full_math_u128.move`,
`math_u256.move`, `sqrt_price_math.move`, `tick_math.move`, `swap_math.move`;
Aave `aave-core/aave-math/sources/wad_ray_math.move` and `math_utils.move` at
`aave/aptos-aave-v3` local commit `919362ba93c6291b25a31282b25d3def6e6357b9`.
Aave wad/ray multiply and divide use checked u256 intermediates and half-up,
ray also has up/down variants; its compounded interest uses a specified
truncated polynomial with nested ray multiplications, not generic power.
The pow loop and ceil division have overflow and failure-order quirks. CLMM
uses Q64 prices, Q128 tick constants with per-step truncation and the exact
source's u256 intermediate checks. Generic mathematical equivalence alone is
insufficient. Maintain each package's original Move checks and abort locations.

Use distinct scratch variants of packages, retaining each public API and
source independently; publish them in separate equivalent states, not behind
an environment switch. No package, gas value, native table or constants have
been changed by this design.

## Failure identity is part of semantics

A native `abort` reports its own module location, whereas existing assertions
may originate in `tick_math`, `sqrt_price_math`, or `math_u256`. Arithmetic and
cast failures are VM status errors, not necessarily Move aborts. Therefore a
native returning the same integer code from `0x1` is insufficient. A wrapper
may convert a typed native result into an abort at the original module and
perform original VM operations for arithmetic failures, *only if* it reproduces
status, substatus, location and ordering for all inputs. A coarse native swap
step spans several original failure locations; it is not eligible unless the
wrapper can reproduce them all, including the exact order in which input
errors occur. If the pinned VM cannot reproduce a failure, keep that path in
Move; do not normalize errors or narrow the input domain without an explicit
protocol change. Compare complete transaction status, not only abort integers.
Gas differs and can itself change out-of-gas outcomes; differential tests must
use sufficient gas, then separately characterize low-gas behavior.

## Integration and gas

Ranvier consumes pinned Aptos crates as Git dependencies; editing a Cargo cache
is not a reproducible patch. A scratch fork/overlay of the pinned Aptos source
must consistently supply `aptos-framework` native registration, Move framework
bundle and `aptos-gas-schedule` to the executor and SP1 guest, with all affected
Cargo lockfiles and package sources pinned to the same revision. Verify the
actual `aptos-vm-environment` native table construction path used by both;
registration only in a test VM does not count. The source patch must retain
upstream license notices. No claims about available injection hooks are assumed.

Add a separately versioned gas parameter per exposed operation; charge before
work, including failures. Choose conservative fixed worst-case charges based on
measured native work and an explicit protocol gas schedule, not speculative
values. A fixed inverse charge must cover its full bounded search and the worst
set-bit pattern; direct public helpers can be called independently and repeatedly.
Validate loading and serialization of the new schedule, missing-parameter
behavior, activation version and out-of-gas ordering. No arbitrary low price,
unmetered fallback, host-dependent timing, floating point, random source or
platform-dependent arithmetic is allowed. Fixed cost is proportional to bounded
worst-case work, not data-dependent elapsed time.

## Settlement and activation

Adding a Move module changes the framework bundle digest. Rust native behavior
is not committed merely by that digest: pin the native implementation and gas
schedule in execution identity and the guest image/verification key, and bind
them to the settlement statement and accepted genesis/parent root. Verify the
actual binding paths rather than assuming the existing digest suffices. A node
and a guest with different tables, arithmetic, version activation, or gas can
produce different outputs or acceptance decisions. Compare native serial,
Block-STM and guest results under the identical execution identity. Old proofs
must not be admitted under a new identity or vice versa.

Ranvier's present framework is genesis-only. The experiment uses a new local
genesis and separate chain identity/state; it does not modify a live network.
A production proposal requires a separately designed and authorized governance
or coordinated network upgrade, framework publication and gas activation,
validator rollout, replay protection, pinned guest/VK transition, rollback and
old-state compatibility. This document does not assert such a path exists.

## Evidence gates

1. Record profile, exact source/lockfile/framework/guest identities and selection.
2. Differentially run #201 CLMM vectors and Aave math tests through original and variant Move APIs;
   cover signed boundary inputs and every tick from -443636 to 443636 inclusive
   (887,273). Check inverse at every representable forward price below maximum,
   and price boundaries immediately around ticks. Exercise both directions,
   exact-in/out, zero amounts/liquidity/prices/divisors, casts, intermediate
   overflow, shifts, fee extremes, rounding ties and all failure ordering.
3. Use reproducibly seeded fuzzing across full primitive domains and all rounding modes; compare all
   return values and complete failures through the real VM, preserving repro
   inputs. Run original suite and native serial/Block-STM/guest parity.
4. After heavy builds are explicitly resumed, one at a time with
   `CARGO_BUILD_JOBS=2`, `CARGO_INCREMENTAL=0`, `nice -n 10`, and shared target
   `/Users/junhoyeo/ranvier-worktrees/shared-executor-target`, build native
   executor and scratch guest. Rerun identical 0/1/2-crossed-tick fixture after warm-up,
   input/state/toolchain/settings; report cycles, PGU, gas, full outputs and
   identities, explaining gas-only differences. The 129.7M/139.8M/142.8M
   numbers are a supplied baseline, not validated by this document.
5. Obtain independent `openai/gpt-6.2-astra` adversarial review of semantics,
   gas and consensus before proposing production. No merge on this experiment.
