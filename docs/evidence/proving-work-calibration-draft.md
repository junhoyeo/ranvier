<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Proving-work calibration: diagnostic estimates for review

**WIP research, not production constants, a safe bound, a fee schedule, or
proof of cost coverage.** These single local SP1 6.10 execution samples are from
different diagnostic guests. All cited guest runs warned of an insecure random
number generator. No settlement proof was generated. The twofold margins below
are explicit diagnostic scenarios, not statistically justified safety factors.
They must not be installed into the execution spec or used for admission.

## Units and model boundaries

PGU means the SDK's normalized execution estimate, not Move gas, proving time,
or money. A whole-wrapper result includes setup and other work outside the
Move meter. The direct-call fixture uses **1,000,000 internal execution-gas
units per external gas unit**, before transaction-specific rounding. A ratio in
PGU/internal gas must be multiplied by 1,000,000 for PGU/external gas; it does
not by itself describe a signed transaction or its fees.

For the proposed model, F denotes batch fixed work, B signed-byte work, A
authentication-kind work, C_exec and C_io the separately reported external
execution and IO gas components, W witness-byte work, and D forced-discard work.
The earlier single-C diagnostic ratios below are historical observations, not
fitted coefficients for either component. Storage fees and refunds are octas;
excluding them from the gas terms does not establish that storage work is free. These symbols identify accounting categories, not
calibrated coefficients. Conceptually the model must also cover module loading,
publishing, and commitments. These measurements do not uniquely separate their
coefficients. In particular, the
loading samples include witness decoding, module data, and wrapper work: do
not add the whole loading delta to an independently charged witness-byte term as
though they were disjoint. Before adding components, either measure exclusive
phases or fit the combined model with independent controls. Do not add a
whole-wrapper baseline to another whole-wrapper measurement.

## Direct-call composite gas classes

The frozen production-shaped direct-call meter and results are documented in
[the short sweep](proving-work-real-gas-61c133a.md) and
[the extended sweep](proving-work-real-gas-extended-61c133a.md). These use the distinct historical `61c133a` direct-entry guest, not the patched
full-transaction generic ELF; these values are not a fit to the patched policy.
The native charge reaches the gas algebra, unlike the older test-meter SHA3
sweep. The fixture root authenticates configuration witnesses, not the locally
installed modules. The samples exclude signed-transaction admission, intrinsic gas,
prologue, epilogue, transaction writes, and fees. They are composite loops,
not isolated opcode or native measurements. Whole-guest PGU is divided by a
narrower internal-gas denominator. The following differences compare N=1,000
and N=10,000 in the same guest; loader and fixed work approximately cancel,
but loop and other changing work do not.

| Composite class | Δ PGU | Δ internal gas | PGU/internal | 2× diagnostic scenario PGU/internal |
| --- | ---: | ---: | ---: | ---: |
| arithmetic | 57,330,232 | 107,919,504 | 0.531231426 | 1.062462852 |
| vector | 121,834,479 | 196,902,000 | 0.618756940 | 1.237513880 |
| SHA3 loop | 117,803,982 | 266,670,000 | 0.441759411 | 0.883518821 |

For example, the vector scenario is 1,237,513.880 PGU per external gas
corresponding to that *composite meter delta*. It is not a standalone vector
native coefficient. The SHA3 loop first hashes 136 bytes and then 32-byte
digests; it cannot identify a general per-byte hash cost. The earlier
[SHA3 size sweep](proving-work-sha3-size-827e24e.md) changes result and record
sizes between N=0 and N=1; at 4,096 bytes its N=1 result is 194,684 PGU lower.
It is not a matched no-hash control and cannot price the hash.
All other gas classes, including signatures and untested bytecodes and natives,
remain uncalibrated.

## Witness bytes and module loading

The replay-only witness experiment under
`/Users/junhoyeo/ranvier-worktrees/witness260-run-88b95ef/` has serialized
`bundle32/witness.bcs` = 772,200 bytes and `bundle4096/witness.bcs` = 776,266
bytes. The roots in `capture32.log` and `capture4096.log` are respectively
`714e35e682c027233b95736314470433323ac2330d093c38cf6dbbe21d46ab15` and
`402bd02cfac8292b673b450953dd605968df75c19ca35753fabef8d9362ad5c3`, both
version 10. `pgu32.stdout.log` and `pgu4096.stdout.log` report 239,482,675 and
239,724,163 PGU; interpreter logs report 219,780,089 and 219,956,789 clocks.
The observed difference is 241,488 / 4,066 = 59.392031 PGU per serialized
byte; a 2× descriptive scenario is **118.784063 PGU/byte**. Different witness
contents and roots confound this comparison. It does not identify the cost of
arbitrary proof nodes, absence proofs, hashing, or state-root updates.

The separate #262 samples are under
`/Users/junhoyeo/ranvier-worktrees/loading262-cases-7a86aa2/`. In each case
`clock.log`, `pgu.log`, `diagnostic.log`, and `parent-info.log` retain the
measurements, gas, and actual roots. Fanout 1/100/200 yielded 36,103,892 /
59,248,978 / 83,323,583 PGU; chain 100 yielded 58,230,870 PGU. Fanout
100→200 changes 101→201 distinct present publisher module keys in a cold full
replay, including the entry module, and 24,074,605 PGU, or **240,746.05
PGU/added key**. These keys are not all witness keys or load calls. Serialized witness size also increases by 127,976 bytes;
this slope includes correlated witness, data and wrapper work. Do not add it
independently to W, C_exec, C_io, or F. A 2× scenario is 481,492.10 PGU/added key.
If, and only if, a real 768-key cap is specified and enforced, the linear
slope-only allowance relative to a hypothetical zero-key baseline is
768 × 240,746.05 × 2 = **369,785,932.8 PGU**, rounded up to 369,785,933.
This is not a total cost, reservation, or bound. For comparison, anchoring the
linear continuation at the observed 201-publisher-module-key whole wrapper gives
83,323,583 + (768 − 201) × 240,746.05 = 219,826,593.35 PGU; doubling that
whole-wrapper estimate gives 439,653,186.70 PGU. This too is not a bound or
an independently additive component. The cap is an assumption, not a measured
or adopted protocol limit. Neither
the extrapolation nor the 2× margin establishes an upper bound, including for
other module sizes, depth, access patterns, or graph structures. The larger
fixtures were not successfully measured. In the separate staged 767 attempt,
`/Users/junhoyeo/ranvier-worktrees/loading262-cases-7a86aa2/staged-fanout-767/prepare.log`
records six 100-module packages succeeding, then package index 6 (signed BCS
28,995 bytes) returning `Keep(MiscellaneousError(Some(EXECUTION_LIMIT_REACHED)))`.
Its cause is unknown, and it is not evidence of a dependency cap. There was no
final call or guest run, and intermediate BCS was not persisted. The earlier
unstaged `fanout-767/prepare-status-retry.log` instead records
`EXCEEDED_MAX_TRANSACTION_SIZE`.

## Publish: measured before and after

The pinned native captures and their whole-wrapper runs are retained at
`/Users/junhoyeo/ranvier-worktrees/evidence-publish-cal-29485ce/`.
`FIXED-RERUN.md` describes the unchanged native captures and comparison; inspect
`*-clock.stderr.log` and `*-pgu.stdout.log` for the raw measurements and
`manifest.json` for fixture identities. The before and after runs use different
guest builds and cannot isolate verification from all changed guest work.

| Case | Before PGU | After PGU | Before clocks | After clocks |
| --- | ---: | ---: | ---: | ---: |
| match100 | 149,881,028 | 137,727,333 | 111,998,300 | 99,775,932 |
| match500 | 556,157,539 | 150,582,840 | 519,071,343 | 115,417,713 |
| match1000 | 1,793,571,377 | 166,501,687 | 1,751,752,262 | 134,780,241 |
| near | 8,321,015,026 | 185,328,034 | 8,282,719,913 | 178,420,364 |

The near case has 2,350 functions, 57,507 module bytes and 26,922 Move gas.
Its funded input root is
`a8634af6b4adf3a82b8265358cd4c712f2a61957bf924078b800718e02f0a855`
and post-root is
`0b2db8d3109338cb554d3a152594a414426dee2979974463fc6fe7edd099722e`.
Twice its measured after value is **370,656,068 PGU** as a whole-wrapper
scenario for this fixture only, not an incremental publish charge. The samples
confound bytes, functions, verification structure and wrapper/output size; they
cannot identify publish per-byte, per-function, per-dependency or fixed terms.
The verify-once assumptions in the design still require qualification.

## Unidentified terms and remaining obligations

The batch fixed F, signed-byte B, authentication-kind A, and forced-discard D
terms cannot be identified independently from these data. Neither can an
exclusive witness-byte W, module-access versus first-use, allocation, or
structural publish coefficient. The composite loop ratios are not fitted C_exec or C_io
coefficients for the patched full-transaction policy. Leave them unspecified rather than assigning zero or treating the
whole-wrapper residual as a measured constant. The provisional twofold examples
above are not simultaneously additive coefficients.

Still unbounded or unqualified: input allocation and parsing before caps;
witness nodes, absence and repeated paths, root updates; cold/warm cache and
attribution; complex module deserialization, linking, dependency graphs,
publish and upgrade verifier failure paths; all enabled native and precompile
families and their size-dependent behavior; transaction signatures, prologue,
epilogue, abort and out-of-budget cleanup, writes, events and output
commitments; peak memory, allocator behavior, shard shape and actual proof
resources. Representative payment and AMM transactions are cross-checks, not
controlled per-class measurements or proof of a worst case. Deterministic caps,
exclusive instrumentation, adversarial and held-out tests, native/guest parity,
and qualified proof runs are required before choosing policy values.
