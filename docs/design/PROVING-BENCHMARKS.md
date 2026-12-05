<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Guest proving-work benchmark plan

**Research plan, not results.** No measurements, coefficients, upper bounds,
fees, safe limits, proof eligibility or deployment readiness are established
here. This plan supports [proving-work accounting](PROVING-WORK.md); it does
not change the VM, admission, gas schedule or product configuration. A
microbenchmark's execution clock is not a proof cost. A restricted diagnostic
guest is not a qualified settlement guest.

## Measurement target and existing instruments

Freeze one pushed Ranvier commit and separately identify all external source
revisions, submodules, Cargo locks, target profile, framework, feature bits and
gas schedule. The Ranvier commit is not the Aptos source revision. The
pinned Move source for the existing guest is Aptos revision
`e33e3c1b9e8c4780b488df66fed58ee990de8b16`. Create an isolated research
worktree from that commit. Benchmark-only instrumentation and fixtures must
have their own source diff and artifact identities; never describe the changed
ELF as the frozen production program.

Start with [`move-core-session`](../../proofs/move-core-session/README.md):
it loads the embedded signer-free `fixture/check.mv`, runs the real Move
interpreter with the upstream test gas schedule, and checks empty effects. It
has no transaction prologue, authenticated state or registered natives. Its
success and abort fixtures exercise the mechanics, not a payment. Build variants
that take deterministic fixture bytes and operands as guest records and assert
or commit result/status and effects. Today the entrypoint calls `expect` on a
Move error, so an abort panics the guest. In a benchmark-only wrapper, capture
and report the Move result and substatus as data, along with completed cleanup
and effects; compare these against native execution. Separately report guest
panic, invalid ELF, executor error, resource termination and host output
failure as infrastructure failures, not Move abort measurements. A controlled
Move error can return guest exit zero only after the wrapper has verified the
expected outcome; preserve its actual Move status. Also run a distinct
production-shaped failure/cleanup case rather than assuming the wrapper's
success exit measures the real lifecycle. Avoid substituting Rust arithmetic for
Move execution. Generate verified scripts/modules; record their disassembly and
actual executed opcode counts. The compiler may eliminate, transform or
introduce work; Move source alone is not the benchmark specification.

[`execute-host`](../../proofs/execute-host/README.md) uses SP1 6.10.0
`MinimalExecutorRunner`, accepts an ELF, a **new** output path and ordered raw
input records (at least one is required), then reports guest exit, `global_clk`,
elapsed time and public bytes. It creates the output file only after guest exit
zero; a failed execution does not provide a public output file. It is an
execution-only tool, not a profiler, proof generator or proof
verifier. Follow the documented RV64 compiler, flags and host commands in
[`sp1-guest-dependency.md`](../evidence/sp1-guest-dependency.md) and the
[Keccak qualification](../../proofs/keccak-qualification/README.md). Record
the actual compiler binary and version, not the name `cargo-prove`: the local
installed tool may be an older RV32 release. Run trusted fixtures with network
disabled, unique output paths, input size limits and actual-process resource
monitoring. Do not present historic host, ELF or scratch-graph receipts as new
measurements of this commit.

Use the existing profiling/PGU machinery only after documenting its exact
version, configuration and what it counts. The [batch profile](BATCH-PROFILE.md)
used sampled function/edge observations: samples are estimates, overlapping
inclusive counts cannot be added, and precompile-internal work was missed.
`global_clk`, sampled RV64 steps, any PGU estimate, peak allocation, peak host
memory, proof trace/shape, proof generation and verification time are distinct
metrics. Preserve SP1 precompile/syscall counts and input sizes separately;
add a supported trace counter if the selected runner cannot expose them. A
hash precompile can reduce clocks without reducing proof cost. Do not treat
an insecure-RNG warning as proof that a guest using randomness is sound.

## Matched experiment design

For each case declare preconditions, operand type/value distribution, fixture
bytes, expected status, effects, output and exact dynamic operation count.
Use a zero-operation baseline and several nonzero counts, including one, small
and large counts bounded by the real VM and runner limits. Control for loop
branch, argument load, dispatch, output, drop and setup: compare matched
verified bytecode programs with the same loop/control/operand plumbing, and
separately measure that plumbing. Unroll a second family where possible to
check loop interactions. Vary runtime inputs and consume results so the
compiler cannot discard work. Check bytecode disassembly and an independent
dynamic counter. Count instrumentation overhead with an otherwise identical
instrumented baseline; compare instrumented and uninstrumented semantics and
outputs. Subtraction produces an estimate, not a per-op upper bound; report
raw runs and residuals. Cold and warm mean explicitly defined VM/module/state
cache states, not OS-cache assumptions. Use a fresh process for cold cases and
specified repeated calls within one guest for warm cases. Preserve allocation
and cache history when that is what is being measured.

Sweep one axis at a time first, then combinations chosen to expose interaction:
operand widths and values, vector/serialized bytes, element count and nesting,
struct fields, type depth, call depth, module/dependency count and topology,
storage paths and witness sizes. Include empty, one, intermediate and
boundary-adjacent sizes, actual chunk or serialization boundaries when known,
and maximum *permitted* sizes only once the relevant limits are specified.
These are experimental sample points, not proposed protocol limits. Repeat
identical input runs, record dispersion and actual execution status, randomize
or interleave cases, and retain timeouts/resource failures rather than dropping
them. Separately model fixed guest setup, marginal work and finalization; do
not infer a zero-size cost by extrapolation if a real zero case is valid.

## Bytecode inventory and coverage

Generate an inventory mechanically from the pinned `Bytecode` enum in
`third_party/move/move-binary-format/src/file_format.rs`, then cross-check it
against the pinned interpreter dispatch, format version and enabled features.
For **each** variant record enabled/rejected/unreachable and reason, fixture,
operand and dynamic count, success and failure cases, data-size axes and
measurement status. Fail coverage review on an unclassified new variant; an
enum entry is not automatically reachable in the chosen profile. The current
source inventory to reconcile is:

- Stack, local and constants: `Pop`, `Nop`, `LdTrue`, `LdFalse`, `LdConst`,
  `LdU8`, `LdU16`, `LdU32`, `LdU64`, `LdU128`, `LdU256`, `LdI8`,
  `LdI16`, `LdI32`, `LdI64`, `LdI128`, `LdI256`, `CopyLoc`, `MoveLoc`,
  `StLoc`.
- Flow and calls: `Ret`, `BrTrue`, `BrFalse`, `Branch`, `Abort`, `Call`,
  `CallGeneric`, `PackClosure`, `PackClosureGeneric`, `CallClosure`. Separate
  taken/untaken, frame and type-argument depth, closure captures and abort path.
- Integer/boolean: `Add`, `Sub`, `Mul`, `Div`, `Mod`, `Negate`, `Shl`,
  `Shr`, `BitOr`, `BitAnd`, `Xor`, `Or`, `And`, `Not`, `Eq`, `Neq`,
  `Lt`, `Gt`, `Le`, `Ge`, `CastU8`, `CastU16`, `CastU32`, `CastU64`,
  `CastU128`, `CastU256`, `CastI8`, `CastI16`, `CastI32`, `CastI64`,
  `CastI128`, `CastI256`. Sweep supported widths and zero, boundary, overflow,
  division-by-zero and valid inputs; equality also needs composite sizes.
- Structs and variants: `Pack`, `PackGeneric`, `Unpack`, `UnpackGeneric`,
  `PackVariant`, `PackVariantGeneric`, `UnpackVariant`,
  `UnpackVariantGeneric`, `TestVariant`, `TestVariantGeneric`. Vary field
  count, nested value size, generic instantiation and matching/nonmatching tag.
- References: `ReadRef`, `WriteRef`, `FreezeRef`, `MutBorrowLoc`,
  `ImmBorrowLoc`, `MutBorrowField`, `ImmBorrowField`,
  `MutBorrowFieldGeneric`, `ImmBorrowFieldGeneric`,
  `MutBorrowVariantField`, `ImmBorrowVariantField`,
  `MutBorrowVariantFieldGeneric`, `ImmBorrowVariantFieldGeneric`. Sweep
  referenced value size/depth and valid and rejected access paths.
- Globals: `Exists`, `ExistsGeneric`, `MoveFrom`, `MoveFromGeneric`,
  `MoveTo`, `MoveToGeneric`, `MutBorrowGlobal`, `MutBorrowGlobalGeneric`,
  `ImmBorrowGlobal`, `ImmBorrowGlobalGeneric`. Separate absent/present,
  first/repeated access, mutations, deletions, resolver and proof work.
- Vectors: `VecPack`, `VecLen`, `VecImmBorrow`, `VecMutBorrow`,
  `VecPushBack`, `VecPopBack`, `VecUnpack`, `VecSwap`. Sweep element type,
  bytes, length, nesting, growth, valid index and bounds/empty failures.

Do not infer a single price per opcode from this list: value-dependent copying,
type construction, storage, and failure cleanup can dominate the dispatch.
The exact interpreter and type/reference checking configuration must match the
profile being calibrated; the test gas meter is not the production meter.

## Native inventory and execution context

Build the authoritative inventory from the **actual registered native table**
in the pinned target profile, not from names in this plan. Record address,
module, function, implementation revision, feature/gas gating, extensions,
input-dependent dimensions, unsupported/rejected reason and test cases. Match
registration to callable framework bytecode and compare table entries against
executed native-call counters. Unclassified, substituted or missing natives
block completeness. Include framework and stdlib registries, not only directly
visible payment calls. Review at least these families and enumerate every
registered function within each:

| Family | Required dimensions and controls |
| --- | --- |
| Signer, address, account and transaction context | creation/borrow, address/value size, sender and chain context; reject missing or forged session data. |
| Vector, BCS, strings and type information | element/byte counts, nested types, type-tag depth, serialization/deserialization, invalid encodings. |
| Hashes and cryptography | SHA2/SHA3/Keccak and any registered hash, signature and curve operations; input bytes, block boundaries, valid/invalid signatures and precompile usage. Distinguish Move natives from transaction authentication outside Move. |
| Tables, objects, storage and resource groups | key/value size, inclusion/absence, insert/remove, warm/cold, handle and context, authenticated proofs, writes and cleanup. |
| Events, aggregators and delayed fields | event type/bytes/count, successful and failing aggregation, repeated accesses, exchange/materialization and effects. Do not silently emulate an unsupported guest feature. |
| Other registered framework natives | enumerate from the actual table, including optional cryptography, random, code or transaction-context natives; measure or explicitly exclude each by enforced feature policy. |

The existing [`table-native`](../../proofs/table-native/README.md),
[`object-native`](../../proofs/object-native/README.md) and
[`type-info-native`](../../proofs/type-info-native/README.md) are library
ports, not executable native benchmarks. Their preparation pins upstream
source; the table needs the correct native builder, real session hash, resolver
and `NativeTableContext`, object needs its context and actual resolver, and
type-info chain ID needs the real transaction context. Native tests or an
empty resolver do not establish authenticated guest behavior. Add a dedicated
benchmark guest that registers the actual target table and extensions and
executes verified Move calls; compare outputs, status and effects with a pinned
native oracle. Measure a native in a minimum verified caller and a matched
non-native caller, then also in end-to-end transaction context. No fabricated
signer, constant chain ID, unauthenticated absence or no-op native may stand in
for a qualified path. If an implementation cannot build, mark it blocked.

## Outside the opcode loop

| Path | Cases and separate counters |
| --- | --- |
| Input and admission | Encoded batch and transaction bytes/count, BCS depth and canonicality, signatures/authenticator types, parsing, auth failures and intrinsic rejection; decoding/allocation caps must precede expensive work. |
| Modules and publish | Deserialize, verify, load, link and type-check; sweep module bytes/count, functions, code and constant bytes, fields, signatures, generic/type nesting, direct/transitive dependencies, width/depth and duplicate/repeated references. Measure cold, already verified and reused modules separately. Test upgrade compatibility, rejected/cyclic or malformed dependencies, failures late in verification, staged/chunked publish and final cleanup. [`defi-local-publish-profile`](defi-local-publish-profile.md) is a native synthetic profile, not a guest proving result. |
| VM transaction lifecycle | Prologue, payload, epilogue, gas and fee handling, events, reads/writes/deletes, serialization and effects; success, kept abort, discard and out-of-gas with cleanup. Hold environment and transaction context fixed. |
| Witness and roots | Full snapshot versus sparse authenticated membership, nonmembership, node/key/value bytes, proof depth, shared paths, duplicate paths, read/write/delete and root updates. Count decoding, validation, hashing, cache hits, proof nodes and commitment output; include malformed/redundant/oversized inputs and rejected roots. Witness attribution and canonical construction are not yet specified. |
| Batch and output | Real empty batch if supported, fixed setup, transaction count, mixed success/failure, shared modules/state, result and public-value bytes, outbox and final root. Control ordering and cache history. |
| Resource behavior | Logical and actual allocation, copies, peak live and cumulative guest allocation, executor memory, trace/shard/precompile shape and disk. A bump allocator can make cumulative allocation relevant even after values are dropped. |

Existing sparse and settlement examples are prototypes with separate
assumptions. The chain184 payment qualification manifest relies on a staged
local graph and its historical receipt does not qualify changed source. The
original full signed-transition RV64 dependency check failed at legacy
`getrandom` 0.1.16. The later scratch entropy partition reached `mio` (or
`socket2` depending on build ordering). A subsequent host/transport partition
removed `tokio`, `mio` and `socket2` from its guest graph; its reported
remaining full-guest boundaries included `ring` and `atty`. These are distinct
diagnostic graphs, not a qualified full adapter or a claim that the original
source now builds. See the [partition evidence](../../proofs/signed-transition-check/README.md).
Do not fill these gaps with fake entropy,
state or silently different dependencies. Record which graph each observation
actually executes; separate synthetic microbenchmarks, full native replay and
qualified full guest measurements.

## Comparison, adversarial cases and held-out evaluation

1. Before fitting, freeze calibration fixtures and seeds; put distinct programs,
   operand distributions, module graphs and realistic payment, AMM, Aave,
   wallet and publish workloads in a held-out set. Avoid splitting repeated
   variants of the same generated program across both sets. Keep a separate
   adversarial set and document its construction and version.
2. Fit and inspect raw baseline-adjusted responses, nonlinearities, residuals
   and interactions across the actual allowed domain. State every extrapolation,
   missing measurement and reachable configuration. Compare native versus
   guest status, effects, public bytes and later deterministic accounting, not
   just clocks. Cross-check predicted versus observed total batch work and
   identify underestimates, including held-out worst residuals. Do not tune on
   the holdout and then report it as independent.
3. Exercise cheap-gas loops; very large or nested values; repeated vector
   growth, copy/drop and allocation; long hashes and invalid signatures;
   adversarial type substitution, module verification and dependency graphs;
   cold-cache churn; repeated or redundant witness paths; late failing
   publishes; malformed BCS; invalid root; kept abort, discard and
   out-of-budget before/after state changes. Verify rollback, fee treatment and
   bounded cleanup with the same native/guest rules. Verify missing witnesses
   fail, not resolve to absence. Record resource exhaustion and lack of result.
4. Sample full proofs only with separately approved resource budgets and
   independently checked ELF identity, public values and proof verification.
   Compare proof shape, latency and resources with clock/PGU predictions; an
   emulator run or a negative proof test is not a proof. An observed maximum
   does not establish a worst-case bound. Derive conservative bounds from
   enforced limits and algorithmic analysis, then validate against both sets.
   Independently review precharges, integer overflow, batch accumulation,
   deterministic cache attribution and recovery from meter exhaustion.

For each run retain a manifest: full commit and dirty diff, source and lock
hashes including staged external source, separate Ranvier and Aptos revisions,
guest compiler version and binary digest plus its distribution/archive digest,
Cargo version, target, flags, features and gas schedule, guest ELF and actual
host runner binary digests, full commands, instrumentation and baseline
identities, machine, runner/prover version and host resource settings. Preserve
the ordered input records with their boundaries, lengths, hashes and retrievable
bytes, or a pinned deterministic generator, its inputs and all information
needed to reproduce those exact bytes. Also retain expected-output bytes or a
retrievable independent reference, resource limits, run order, timestamps, exit/status,
public bytes hash, clocks, counters, sampling rate, time and resource observations.
Keep raw logs and any failed observations alongside derived analyses. Report
what was measured, the profile covered, remaining gaps and whether results
are reproducible. Never conflate fee-holder inflow including storage principal
with prover revenue.

## Phases and stop conditions

1. Freeze inventory and build the core guest plus matched opcode harness;
   validate disassembly, counts, output parity and baseline sensitivity.
2. Implement registered-native harness and storage/witness cases with correct
   contexts; classify blockers rather than claiming missing support.
3. Extend to publish, lifecycle and mixed-batch full guest execution; compare
   against native replay, and document cache and attribution rules.
4. Freeze calibration and holdout sets; evaluate proposed accounting against
   adversarial, failure and held-out cases. Establish bounded input and work
   rules and resource limits independently of the observed maxima.
5. After separate review and resource authorization, verify representative
   proofs and compare actual resource use with the cost model. Only then can a
   separate design propose limits and fees; funding needs its own qualification.

Stop if source identity or profile differs, an enabled operation lacks coverage,
expected status/effects differ, a measurement is dominated by unaccounted setup
or instrumentation, resources run out, or a supposed bound depends on an
unbounded input. No admission, pricing or funded operation is authorized by
this document.
