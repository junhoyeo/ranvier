<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Proving-work calibration: diagnostic estimates for review

**WIP research, not production constants, a safe bound, a fee schedule, or
proof of cost coverage.** These single local SP1 6.10 execution samples are from
different diagnostic guests. All cited guest runs warned of an insecure random
number generator. No settlement proof was generated. The twofold margins below
are explicit diagnostic scenarios, not statistically justified safety factors.
They must not be installed into the execution spec or used for admission.

## Current variable-issuance scenario

The owner superseded the fixed two-deposit issuance and 4 MiB witness scenarios
below. The current unqualified scenario caps the witness at 2,097,152 bytes and
permits up to four deposits. D_issue(0) = 0; for positive n, D_issue(n) =
85,535,726 + 115,000,000 × n PGU. These issuance values have not been measured
on the variable-count guest. With the existing forced-only assumptions, the
maximum reservation is 1,417,060,648 PGU against a 1,500,000,000-PGU budget,
leaving 82,939,352 PGU. This arithmetic is not a liveness guarantee or bound;
D_discard, witness shapes and failure paths remain unqualified. The older
fixed-two-deposit and 4 MiB figures below are historical comparisons only.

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
The historical single-ratio diagnostics below do not independently fit either
gas component. Storage fees and refunds are octas; excluding them from gas
does not establish that storage work is free. These symbols identify accounting
categories, not qualified coefficients. The owner-selected diagnostic scenarios
are F = 85,535,726 PGU/batch, A = 85,535,726 PGU once per Kept transaction
of the pinned authenticator kind (not per signer), B = 4,518 PGU/signed byte,
W = 119 PGU/witness byte, C_exec = 1,237,514 PGU/external execution gas,
and C_io = 202,106 PGU/external IO gas. C_io is a residual diagnostic
scenario, not an independently isolated IO price. F and A each reuse twice the same whole-wrapper baseline;
they are not independent setup and authentication measurements. B comes from a
mixed-ELF composite secant, not an isolated byte price.
The owner also selected a provisional 1,500,000,000-PGU budget and a
2,048-function cap per compiled module, not per transaction. The structural
scenario below also uses K = 2 and an owner-selected D_discard. None are
deployed or qualified limits. These values do not
establish coverage, and must not be installed as policy. Conceptually the model must also cover module loading,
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

The source for the archived #260 experiment is on the retained branches
`test/witness-replay-calibration` (`88b95ef4`) and `test/witness-replay-only`
(`8e7890fd`). [#309](https://github.com/junhoyeo/ranvier/issues/309) tracks
calibration on current main. These commits identify the historical measurement;
they are not a proposed policy or guest dependency.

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
independently to W, C_exec, C_io, or F. A 2× scenario is 481,492.10 PGU/added key. As a sensitivity calculation only,
ceil(481,492.10 / 1.23751388) = 389,081 internal gas per observed key. Both
numerator and denominator already include a 2× scenario, so their margins cancel;
the historical composite-loop denominator, witness overlap, and different work
scopes make this comparison confounded. It is not a dependency gas-price
recommendation. This scenario does not justify a separate per-transaction
loading allowance or a dependency gas-price bump. A 768-key
cap is not validated, and the larger shapes do not establish an upper bound for
other module sizes, depth, access patterns, or graph structures. The larger
fixtures were not successfully measured. In the separate staged 767 attempt,
`/Users/junhoyeo/ranvier-worktrees/loading262-cases-7a86aa2/staged-fanout-767/prepare.log`
records six 100-module packages succeeding, then package index 6 (signed BCS
28,995 bytes) returning `Keep(MiscellaneousError(Some(EXECUTION_LIMIT_REACHED)))`.
Its cause is unknown, and it is not evidence of a dependency cap. There was no
final call or guest run, and intermediate BCS was not persisted. The earlier
unstaged `fanout-767/prepare-status-retry.log` instead records
`EXCEEDED_MAX_TRANSACTION_SIZE`.

### Preliminary split-model comparison

Typed extraction with the reviewed diagnostic source at `0a33dc9` reports
`Keep(Success)` and total/execution/IO gas (3, 3, 1), (12, 12, 1), and
(21, 21, 1) for the three fanout native outputs, respectively. The extraction
log is `/Users/junhoyeo/ranvier-worktrees/fee-diagnostic-loading-0a33dc9.log`.
The totals are not necessarily the sum of rounded component values. Guest fee
event parity remains unqualified. Each case's `diagnostic.log` records witness
sizes 123,180, 241,537, and 369,513 bytes; `pgu.log` records 36,103,892,
59,248,978, and 83,323,583 PGU. The preliminary comparison uses the provisional
C_exec = 1,237,514 PGU/external execution gas and W = 119 PGU/serialized byte:

| Range | Δ execution gas | Δ witness bytes | C_exec × Δgas + W × Δbytes | Δ measured PGU |
| --- | ---: | ---: | ---: | ---: |
| 1 → 100 | 9 | 118,357 | 25,222,109 | 23,145,086 |
| 100 → 200 | 9 | 127,976 | 26,366,770 | 24,074,605 |

For example, 9 × 1,237,514 + 118,357 × 119 = 25,222,109. The
coefficient C_exec rounds up twice the historical vector-loop composite ratio
0.61875694 × 1,000,000; W rounds up twice 59.392031 PGU/byte. Both originate
in different guests and imperfect comparisons. Execution gas, module structure,
and witness size co-vary in the fanout runs, so these are descriptive comparisons,
not independent component fits, proof of coverage, or a bound for other inputs.
The near-cap and failure cases remain unmeasured. The equal sampled IO counters
contribute no IO delta in this comparison; they do not imply zero IO cost.

## IO residual: paired local diagnostic

The retained pair at `/Users/junhoyeo/ranvier-worktrees/io-calibration-evidence-6ea4d2c/`
uses the same synthetic parent root
`66dbdf230c72d5f6ddc9cbfa384fa9eff26e9790c3ebe9b128021c72eceb1a61`,
version 2, and a 3,424-byte signed transaction in each case. The read-loop
counts are 10 and 100; the records differ in their input and signatures. See
`pair-completion.json`, `native-{low,high}-manifest.json`, the native captures,
`receipt-{low,high}.json` and `guest-{low,high}-{gas,clock}.*` for recorded
inputs, outputs, process exits, hashes and commands. Both executions used the
same recorded ELF SHA-256
`fd54bf7d489fd885893aa0dfde14ede5c0caf3af54a2e17c38f43e0057fedc1b`;
receipts are operator-recorded. Both emitted the insecure-RNG warning and did
not generate proofs.

| Count | Witness bytes | Execution gas | IO gas | Whole-wrapper PGU | Clocks |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 135,677 | 7 | 11 | 39,162,878 | 31,206,380 |
| 100 | 232,666 | 8 | 103 | 61,238,955 | 50,338,480 |

Using the *already provisional* W and C_exec, the observed difference leaves
(22,076,077 − 119 × 96,989 − 1,237,514 × 1) = 9,296,872 PGU over
92 IO gas. The owner-selected 2× scenario rounds
ceil(2 × 9,296,872 / 92) = **202,106 PGU/external IO gas**. Loop, witness,
outputs, roots and other work co-vary; the residual depends on other selected
coefficients and is not an isolated IO price, statistical margin or bound.
No general fee coverage or runtime safety follows from this one pair.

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
The B scenario above is ceil(2 × (185,328,034 − 42,767,863) /
(63,918 − 801)) = 4,518 PGU per signed byte. This secant mixes the fixed near
guest with the old baseline guest and changes functions, structure, and output
size as well as signed bytes; it is not an isolated per-byte coefficient.
Twice the near measured after value is **370,656,068 PGU** as a whole-wrapper
scenario for this fixture only, not an incremental publish charge. The samples
confound bytes, functions, verification structure and wrapper/output size; they
cannot identify publish per-byte, per-function, per-dependency or fixed terms.
The verify-once assumptions in the design still require qualification.

## Direct verifier-boundary comparisons

The [direct verifier-boundary experiment](https://github.com/junhoyeo/ranvier/pull/273)
reports evidence at commit `8430c63`, using capture source `d4b4f4e9d0816c17260bb69f571ca0538f2e4e85`.
It uses a research VM configuration with 2,048 maximum function definitions per
compiled module; the upstream constructor at the pinned revision sets that
option to `None`. It is not production enforcement. Evidence is documented in
`/Users/junhoyeo/ranvier-worktrees/verifier-boundary-diagnostic/docs/evidence/verifier-boundary-direct.md`;
artifacts, capture reports, profile manifests, and execute-only logs are under
`/Users/junhoyeo/ranvier-worktrees/verifier-boundary-d4b4f4e-2qbnxya4/`.
The typed native fee extraction is `fee-diagnostic-0a33dc9.log` in that
artifact directory. Each case is one signed transaction: the retained signed
vector has a one-byte BCS vector prefix, excluded from the signed byte counts
below. The scenario assumes F once per batch and A once per qualifying kept
transaction; each of these batches contains one transaction. Witness encoding
and future meter attribution still require qualification.

| Case | Native status | Signed / witness bytes | Exec / IO gas | Scenario PGU | Observed PGU |
| --- | --- | ---: | ---: | ---: | ---: |
| Fresh 2,048 functions | Keep(Success) | 52,660 / 133,531 | 66 / 11 | 508,778,611 | 154,924,140 |
| Fresh 2,049 functions | Keep(MiscellaneousError) | 52,686 / 133,531 | 66 / 2 | 507,077,125 | 65,604,660 |
| Incompatible upgrade | Keep(MiscellaneousError) | 52,701 / 189,769 | 69 / 3 | 517,751,865 | 83,309,669 |

For example, the first scenario is 85,535,726 × 2 + 4,518 × 52,660 +
119 × 133,531 + 1,237,514 × 66 + 202,106 × 11 = 508,778,611. Each computed
scenario is below the owner-selected diagnostic 1,500,000,000-PGU budget; that
is only a comparison under these assumptions, not admission or a liveness or
safety guarantee. The over-limit verifier status is
`MAX_FUNCTION_DEFINITIONS_REACHED`; the upgrade status is
`BACKWARD_INCOMPATIBLE_MODULE_UPDATE`. Neither case wrote the target module.
Guest executions returned successfully with public outputs equal to pinned
native expected outputs, including the kept failures; this does not establish
that the proposed proving-policy evaluator supports all those statuses.
Only direct one-transaction publication was measured. Staged and in-batch
publication, other failure classes, aggregate limits and proof generation remain
unqualified. These are synthetic fixtures, not an authenticated production head;
both guest executors emitted insecure-RNG warnings.

## Prepared-profile A/B cross-check

The synthetic prepared-profile execute-only A/B runs at `bb93b22` are retained
in `/Users/junhoyeo/ranvier-worktrees/ranvier-prepared-batch-5d74518/interpreter-bb93b22/`
as `issuance-pgu.log` and `signed-pgu.log`. A issuance measured 114,660,034 PGU;
B, a signed payment plus a withdrawal, measured 128,569,589 PGU. See
`chain184-unified-native-draft.md` in the publication-withdrawal evidence for
their roots and synthetic fixture scope. Both use a different ELF and warn about
insecure RNG. A is an issuance path, not automatically a signed-user-auth case.
The owner-selected diagnostic D_issue_batch = 229,320,068 PGU is twice the
114,660,034 PGU whole-wrapper A observation for this exact two-deposit issuance
item. It is one item per allowed batch, not a fitted per-deposit/base split;
a variable-count guest needs new calibration. This is not a bound or evidence
for other deposit counts, and the wrapper overlaps other charged work.
For B, F plus two hypothetical qualifying A charges is 256,607,178 PGU before
other terms, versus 128,569,589 observed. Whether those authentication charges
apply and the exact witness, signed-byte and gas inputs require confirmation.
This arithmetic does not demonstrate policy fit, a signed budget, or safety.

## Conditional whole-wrapper scenario comparisons

The following arithmetic uses the owner-selected scenarios above as a diagnostic
model, not a safe proving bound or an admission test. F is once per batch and
A is once per qualifying kept transaction, not per signer. The calculations
assume the indicated authentication classifications and that the retained witness
BCS length equals the future canonical metered length; those assumptions need
independent verification. The complete witness and signed-vector artifact
lineage must also match the measured guest run. Costs from the whole-wrapper
baseline, witness, gas, and issuance scenario can overlap. A value above an
observation is not proof of policy fit, fee coverage or an upper bound. Actual
proof costs, all status paths, K and D_discard remain unqualified.

The synthetic IO pair and publish cases have one transaction, so the illustrative
model is F + A + B × signed bytes + W × witness bytes + C_exec × execution gas
+ C_io × IO gas. `fee-diagnostic-results-0a33dc9.log` contains typed native
fee statements for the publish cases; the IO pair's native facts are in its
retained manifests. Values are in PGU; no storage octas are added as gas.

| Fixture | Signed bytes | Witness bytes | Exec / IO gas | Scenario | Observed |
| --- | ---: | ---: | ---: | ---: | ---: |
| IO count 10 | 3,424 | 135,677 | 7 / 11 | 213,572,411 | 39,162,878 |
| IO count 100 | 3,424 | 232,666 | 8 / 103 | 244,945,368 | 61,238,955 |
| publish baseline, old ELF | 801 | 135,588 | 4 / 2 | 196,179,610 | 42,767,863 |
| publish match100, fixed ELF | 58,655 | 135,588 | 74 / 13 | 546,413,128 | 137,727,333 |
| publish match500, fixed ELF | 59,757 | 135,588 | 75 / 13 | 552,629,478 | 150,582,840 |
| publish match1000, fixed ELF | 61,022 | 135,588 | 77 / 13 | 560,819,776 | 166,501,687 |
| publish near, fixed ELF | 63,918 | 135,588 | 80 / 14 | 577,818,552 | 185,328,034 |

The near case's single compiled module has 2,350 functions, so it exceeds
the owner's provisional 2,048-function per-module cap; its row is a diagnostic comparison, not an admissibility
claim. The B coefficient itself came from the mixed-ELF baseline/near secant,
and F and A repeat a whole-wrapper baseline, so these are not held-out fits.
For loading fanout 1/100/200, with a single qualifying A and S signed bytes,
the same expression gives respectively 189,644,520 + 4,518 S,
214,866,629 + 4,518 S, and 241,233,399 + 4,518 S versus 36,103,892,
59,248,978, and 83,323,583 measured PGU. The retained `transactions.bcs`
vector is 210 bytes per fixture; its individual signed encoding has not been
independently decoded, so S is left symbolic.

For the #260 two-transaction witness runs, let S be the sum of the individual
signed BCS lengths. Their `transactions.bcs` vector is 9,359 bytes, not a
verified per-transaction length. Assuming two qualifying A charges and using
typed native gas totals (execution 51; IO 99 and 100), the respective scenarios
are 431,620,686 + 4,518 S and 432,306,646 + 4,518 S PGU, versus 239,482,675
and 239,724,163 observed. The witness inputs and differing roots are documented
above. For the distinct minimal AMM fixture, native typed outputs report two
kept successes with combined execution 50 and IO 98; its separate guest witness
and PGU provenance have not been established here. Its expression remains
338,289,266 + 4,518 S + 119 W_bytes; the 9,359-byte vector does not establish
S, and #260 witness lengths must not be substituted as its own.

For synthetic #205 B, native typed extraction reports two kept successes,
execution 12 and IO 21. If the candidate 192,652-byte witness is confirmed to
be the guest's canonical witness and both transactions qualify for A, the
scenario is 298,627,160 + 4,518 S PGU versus 128,569,589 observed. Its signed
vector is 843 bytes, not two independently decoded signed lengths. For A, the
selected two-deposit D_issue_batch is twice the *whole wrapper*; with F and a
candidate 257,827-byte witness, F + D_issue_batch + W × bytes is 345,537,207
PGU versus 114,660,034 observed, before any other applicable terms. Adding F
and W deliberately overlaps the whole-wrapper D assumption. Witness lineage and
encoding remain to be confirmed, and neither case represents a finalized
on-chain deposit or production proof.

## Historical provisional structural scenario

The owner's illustrative profile assumes a 1,500,000,000-PGU batch budget,
a 4,194,304-byte witness cap, at most one issuance item, and K = 2 forced
items. Ordinary transaction assumptions are at most 65,536 signed bytes,
500 external execution gas and 2,000 external IO gas. The distinct forced-item
assumptions are at most 4,096 signed bytes, 100 external execution gas and 200
external IO gas. The verifier scenario caps functions at 2,048 per compiled
module. D_discard = 85,535,726 PGU is owner-selected and unmeasured. These
parameters and enforcement are not qualified or deployed limits.

Under those assumptions, with a shared witness cap charged once, one issuance
item and two forced items each assigned the larger of the kept branch (A plus bounded gas work)
and discard D_discard, the illustrative arithmetic is:

```text
F + W×4,194,304 + D_issue_batch
  + 2×(B×4,096 + max(D_discard, A + C_exec×100 + C_io×200))
= 85,535,726 + 499,122,176 + 229,320,068 + 2×268,214,054
= 1,350,406,078 PGU
1,500,000,000 − 1,350,406,078 = 149,593,922 PGU
```

This is a numerical scenario only, not a demonstrated liveness guarantee.
It assumes the stated caps can all be enforced before the associated work,
that the proposed outcomes and allocations are supported, and that omitted
paths are bounded. Those conditions, the actual witness cap, failed/discarded
paths, gas measurements, and resource bounds remain unqualified. The ordinary
transaction caps are not substituted for the distinct forced-item caps in this
calculation. F and witness charges can overlap the whole-wrapper-derived
issuance scenario; that is an owner-selected margin, not independent fitting.

## Unidentified terms and remaining obligations

The batch fixed F, signed-byte B, authentication-kind A, and forced-discard D
terms cannot be identified independently from these data. Neither can an
exclusive witness-byte W, module-access versus first-use, allocation, or
structural publish coefficient. The composite loop ratios are not fitted C_exec
or C_io coefficients for the patched full-transaction policy. Leave qualified policy
coefficients unspecified rather than assigning zero or treating the whole-wrapper
residual as a measured constant. The provisional twofold examples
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
