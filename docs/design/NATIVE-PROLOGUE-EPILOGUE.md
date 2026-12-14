<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Native prologue/epilogue experiment

Status: **research only, not qualified for production or settlement**.
Measurement base: `67ad617`. This experiment replaces successful Move validation
and fee cleanup with Rust for the pinned chain-184 fee-payer shape. The native
node and canonical payment-guest preparer do not apply the overlay. The research
preparer patches a copy of Aptos VM in a separate archived source tree. Only an
explicit Cargo patch argument selects that copy, and the research builder writes
artifacts in the archive's private target directory.

## Result

The final guest and unmodified baseline produce identical public bytes for all
four retained fixtures. In a 100-payment batch, the native path reduces SP1 6.10
executor cycles by 26.93% and estimated proving gas by 25.21%. These are executor
measurements, not proof generation, proving time, or a production throughput claim.

| Fixture | Baseline cycles | Native cycles | Baseline PGU | Native PGU |
| --- | ---: | ---: | ---: | ---: |
| 1 payment | 33,695,901 | 31,419,244 | 40,339,046 | 38,691,821 |
| 10 payments + withdrawal | 83,008,324 | 66,847,631 | 87,404,931 | 73,256,037 |
| 100 payments | 534,220,389 | 390,345,747 | 519,400,397 | 388,461,283 |
| 1 payment + withdrawal | 39,216,799 | 35,919,062 | 45,682,076 | 43,178,945 |

At 100 payments, prologue-only measured 461,968,650 cycles / 454,967,551 PGU;
epilogue-only measured 464,084,519 cycles / 456,332,871 PGU. The two savings are
not additive: each single-path variant retains interpreter overhead that the
combined variant can avoid. These results have not been combined with the
separate layout-cache experiment in PR #241.

[Machine-readable evidence](../evidence/native-prologue-epilogue.json) records
the ELF and input hashes, exact counters, and public-output hashes. The
recorded rows come from the combined guest rebuilt after the interrupted
session (`native-both-v2.elf`), SHA-256
`c041a8a368cef72386e41d79c7ee4dae9b099c6ce8932659613fae6a206599f6`; a second
rebuild (`native-both-final.elf`) is byte-identical and reproduced its counters.
An earlier build from the same clean revision (`native-both-v1.elf`, SHA-256
`b52b6de044c55b606432456e444cba423b27accc8c95e1acb84270274c0d51f9`) produced
different ELF bytes and counters about 1% away from the recorded rows. These
guest builds are therefore not bit-reproducible across rebuilds; read the
counters as measurements of the recorded ELF.

## Scope and implementation

The Aptos VM overlay replaces `unified_prologue_fee_payer_v2`,
`unified_epilogue_v2`, and fee-statement emission for sequence-numbered
transactions with master signers, a fee payer, no secondary signers, and the
required framework features. The prologue requires key authentication for both
sender and payer. Simulation and unsupported dispatch shapes use Move.

The VM hashes the pinned framework modules before selecting the Rust path.
Resource reads use the current session's resolver. The prologue checks expiry,
chain id, authentication keys, replay sequence and gas affordability. The
epilogue transfers fees into the existing Ranvier fee-holding store, increments
the sender sequence and emits the withdrawal, deposit and fee-statement events.
Fee handling follows this TaoCoin framework; it does not burn the fee supply.

The Rust path records no effects until all supported checks succeed. Unsupported
encodings, missing resources that require creation, arithmetic overflow,
nonzero refunds and concurrent-balance paths fall back to Move. Resource writes
and events join the normal session finish path, including resource-group merging;
a collision with an interpreted write fails instead of silently overwriting it.
The intended conservative fallback still needs broader differential coverage.

The source patch and the input and output Aptos VM trees are digest checked.
The final patch was applied with zero fuzz to the pinned metadata overlay and
its result matched the historically compiled source tree.

## Historical verification at `67ad617`

- All four guest fixtures exit zero, pass witness closure and produce exactly
  the same public bytes as the baseline, including the output digest, final root,
  fees, version and withdrawal commitment.
- `native_validation_experiment` compares full serialized transaction outputs
  and final state roots against independently retained Move reference files.
  It runs serial and two-worker Block-STM execution and requires equality.
  Both tests pass for each of the four fixtures (eight test invocations).
- The replay test invokes the VM directly, bypassing batch admission's own
  sequence check. It requires a repeated transaction to discard with
  `SEQUENCE_NUMBER_TOO_OLD`, without writes, events or gas. A later transaction
  from the same sender must discard with `SEQUENCE_NUMBER_TOO_NEW`.
- A temporary mutation that bypasses the Rust prologue's sequence comparison
  makes that direct-VM test fail. The original source was restored afterward.
  Earlier mutations that increment the sequence by two or emit a deposit event
  naming the payer instead of the holding store also fail the reference checks.
- The 10- and 100-payment fixtures include kept aborts; the two withdrawal
  fixtures cover the appended withdrawal. Full output equality includes gas,
  fee statements, write sets, sequence effects and event bytes.
- The final host executor suite with the overlay and 10-payment fixture passes:
  58 passed, 0 failed, 7 ignored (fixture-dependent/manual tests).
  `cargo clippy --offline --tests` succeeds with existing warnings; the new test
  passes `rustfmt --check`, and the overlay preparer passes Python syntax checks.

The existing `chain184_batch` integration test requires a mid-batch abort and
therefore rejects the 1-payment and 1-payment-plus-withdrawal fixtures at its
fixture-shape assertion. Those historical failures are not successful checks;
the new reference test covers both fixtures without that unrelated requirement.
The research tests are ignored by default. When explicitly selected, both fail
if the fixture path or a required input is missing.

In the #292 follow-up, the retained baseline and final experiment ELFs were
rerun against all four fixtures with the retained SP1 mock executor. The runs
reproduced the recorded counters and compared the full 256 public bytes. The
output digest also matched the SHA3-256 of the retained Move `outputs.bcs`, and
each post root matched the retained Move `readback.json`. This reran the
historical guest artifacts, not the host suite or a new current-main ELF. The
runner hash and per-fixture root and output digest are in the evidence JSON.

## Current-integration build and fixture parity

The #283–#296 integration tree (the five experiment implementation files are
byte-identical at `cfc2f79e` and every later commit on that branch) was archived by the research preparer
into a fresh stage outside the checkout. All 19 canonical overlay trees were
reconstructed and the research VM copy passed its input, patch and output
digest checks. The preparer pairs the private research block executor and
`aptos-vm-environment` with the current executor's v3 cache constructors only
inside that archive; the canonical payment preparer, its manifests and locks
are unchanged. Twelve portable guards (`test_prepare.py`) cover destination,
checkout and symlink protection, the identity of the research patches and the strictness
of the report comparator.

Fresh current-integration RV64 builds with cargo 1.97.1 and the pinned SP1 RV64
`rustc` (1.96.0-dev), `--offline --locked`:

| ELF | SHA-256 |
| --- | --- |
| research (`build_guest.sh`) | `46f9ce9b366399bfdc3b92f5737501c4e87f6681aaf57085453ea4df66aa8c76` |
| baseline (`build_guest.sh --baseline`) | `3d013659e34c5cb28ccd38d6aa23d05cdcac9df9c5f99fc8fdaa76e2ac64e586` |

Under the retained SP1 6.10 mock executor (runner
`263ff2848393635737bf62b27895ad12286786c62e580899d1db557379fb95eb`), both
ELFs exit zero on all four retained fixtures. Their 256 public bytes are equal
to each other and to the historical public SHA-256 recorded in the evidence JSON for every
fixture. Executor counters on this exact build:

| Fixture | Baseline cycles | Research cycles | Baseline PGU | Research PGU |
| --- | ---: | ---: | ---: | ---: |
| 1 payment | 33,793,367 | 31,398,308 | 40,408,938 | 38,680,123 |
| 10 payments + withdrawal | 83,329,365 | 67,084,036 | 87,652,009 | 73,436,094 |
| 100 payments | 536,633,327 | 393,039,548 | 521,339,794 | 390,471,117 |
| 1 payment + withdrawal | 39,337,733 | 35,921,330 | 45,770,031 | 43,184,803 |

At 100 payments the research build saves 26.76% cycles and 25.10% estimated
proving gas, consistent with the historical measurement. These remain
executor counters, not proof generation.

The host differential was compiled from the same research stage with its
explicit Cargo override. Both `native_validation_experiment` tests pass for
each of the four fixtures (eight invocations): serial and two-worker Block-STM
outputs and post-state equal the retained Move references, and a replayed
sequence is rejected on every fixture. The future-sequence probe runs only when
the fixture has a later transaction from the first sender, so it is exercised
on the 10- and 100-payment fixtures, not on the 1-payment fixtures. Running the same binary without a fixture
directory fails both tests with `select a retained reference fixture`; a
missing input never reports a pass.

## Reproduction

From the research branch, choose a new absolute `RESEARCH_STAGE` outside the
checkout. Provide the pinned Aptos checkout, the four pinned Cargo archives, and
the SP1 Rust compiler from the draft guest's RV64 build environment. The archive
keeps its canonical `.chain184-guest` intact and carries the research VM at
`.native-validation/aptos-vm`. The experimental builder selects that copy.

```sh
python3 proofs/chain184-native-validation-experiment/prepare.py \
  "$APTOS_CHECKOUT" "$REGISTRY_ARCHIVES" "$RESEARCH_STAGE"
proofs/chain184-native-validation-experiment/build_guest.sh \
  "$RESEARCH_STAGE" "$SP1_RUSTC"
```

The first command archives `HEAD` by default (or an explicit integration tree
with `--revision`). The second builds `ranvier-chain184-batch-draft` with the
pinned guest flags and `--offline --locked`. The ELF is written under
`$RESEARCH_STAGE/target/riscv64im-succinct-zkvm-elf/release/`.

To run the host differential over all four retained fixtures, set
`REFERENCE_ROOT` to the absolute directory containing the `batch-*` directories.
Use the private research stage for the diagnostic host lockfile. The pinned
Aptos sources used by the **host build** must also be private and writable:
`aptos-cached-packages` generates framework files there. A writable target
directory alone is not enough. Do not grant write access to a shared checkout.

```sh
set -eu
cd "$RESEARCH_STAGE/crates/ranvier-aptos-executor"
for fixture in 1 10 100 w1; do
  RANVIER_CHAIN184_BATCH_DIR="$REFERENCE_ROOT/batch-$fixture" \
    cargo +1.97.1 test --offline --target-dir "$RESEARCH_STAGE/target/host" \
    --config "patch.\"https://github.com/aptos-labs/aptos-core\".aptos-vm.path=\"$RESEARCH_STAGE/.native-validation/aptos-vm\"" \
    --test native_validation_experiment -- --ignored
done
```

Local retained evidence (not portable repository inputs):

- Logs and ELFs: `/Users/junhoyeo/ranvier-worktrees/native-prologue-epilogue-evidence`.
- Fixtures: `/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/batch-settlement-evidence`.
- Guest inputs use `final-batch-1d71844/batch-{1,10,100,w1}` for witness and pins,
  and `batch-{1,10,100,w1}` for signed transactions and native reference outputs.
- `measure.sh` in the evidence directory invokes the retained `batch-gas-study`
  SP1 6.10 executor for each fixture and compares public bytes against baseline.

## Adoption diagnostics at `ad4ddbdd` (#292, #329)

Status: **research only**. Nothing here selects the overlay by default, changes the
canonical payment preparer or touches the general v3 guest. `aptos-vm.patch`
(SHA-256 `ef814f686686b49b02c0be1ab1c4559ce0e8b20ac6bfe14f95c089949b47a3ad`) is unchanged,
so the tables above still describe that patch at the revisions they were built from.
Everything measured at `ad4ddbdd` is listed below with its own artifact hashes; the
[machine-readable evidence](../evidence/native-validation-adoption.json) has the full rows.
The checks are defensive. They run the retained transactions on copies of the retained
state with edited keys, balances and feature flags. No check replaces framework code or
looks for an input that passes validation when it should not. Equal outputs are not
ordered-read parity, not Block-STM adoption and not a production qualification.

### What was added

| Path | Purpose |
| --- | --- |
| `proofs/chain184-native-validation-experiment/aptos-vm-exact-pin.patch` | Opt-in delta on `aptos-vm.patch`. It decides the framework pin again on every use and adds host-only path counters (compiled out of zkVM builds, so the guest cannot show which path ran). It makes `native_validation` and its `diagnostics` module public: research tree only, not for a qualified tree. SHA-256 `02caf2f12eb070b09eb80fde7a70c92b63ff8d958b586e74451542cea74280ce`, tree digest `fb4955a4109b14c94b4341a80cddc3e03ce7ee710ecad96b2843303f89289d47`. |
| `proofs/chain184-native-validation-experiment/pin_memo.rs` | The pin decision helper, free of VM types, with its own unit tests. `prepare.py --exact-pin` copies it into the VM tree. |
| `proofs/chain184-native-validation-experiment/prepare.py --exact-pin` | Stages that variant and its census test. Without the flag the stage is the one described above. |
| `proofs/chain184-native-validation-experiment/exact-pin-census.rs` | Stage-only host test: which path each call took. It needs the host-only counters of the exact-pin variant; the cached-pin and canonical builds have none. |
| `crates/ranvier-aptos-executor/tests/native_validation_adoption.rs` and `tests/support/native_validation_cases.rs` | Synthetic state matrix (19 cases) and its runner. Ignored by default. They compile against the canonical graph and against every research VM. |
| `proofs/chain184-native-validation-experiment/compare_adoption.py` | Compares the matrix reports of builds. It checks each run summary, requires completed cases, and fails on missing, extra or malformed cases or an output difference. Read differences are only classified. |

### How the pin decision behaves

- **Cached pin (`aptos-vm.patch`).** `NativeValidation` keeps a `OnceCell<bool>` on `AptosVM`.
  Block-STM builds one `AptosVM` per executor task: one for a serial block, one per worker
  thread for a parallel block. The first call of a task reads the 17 pinned modules and hashes
  them. That answer, including a mismatch or a read error, is reused for every later prologue
  and epilogue of the task. A decision reached on one view of the modules must not be reused
  on another view of mutable modules; the cached pin does exactly that.
- **Exact pin (`aptos-vm-exact-pin.patch`, `pin_memo.rs`).** Every call reads the 17 modules
  through the module storage of the current transaction and compares them with the pinned
  hashes. A mismatch, a missing module or a read error returns to the Move path of the pinned
  Aptos VM for that call (whether swallowing such errors is safe in parallel Block-STM is open;
  see "Errors from native reads" below). A fixed slot may reuse its prior **comparison result**
  for the same immutable byte allocation. The overall decision is recomputed on every call,
  including after a failed read. From reading the block executor,
  each use is an ordinary module read that Block-STM records in the transaction's captured
  reads and validates against in-block module updates (`CapturedReads::module_reads`,
  `validate_module_reads`); that is a code reading, not a measurement in a parallel block. The
  cost is about 93,000 cycles per payment in the guest.
- **What already protects the chain-184 batch guest.** `execute_batch_inner` accepts only
  `fixture_alpha::pay` and `tao_withdraw::withdraw` from the pinned sender and fee payer.
  `reject_profile_writes` (and `reject_module_and_verifier_config_writes` in the assumed-parent
  mode) rejects any block that writes a module, `Features`, the gas schedule, the clock or the
  deposit cursor. That is a property of the adapter, not of the overlay. Another embedding of
  the overlay, such as a node, would need its own guard or the exact pin.

### Checks

All checks use the pinned retained fixtures; the matrix uses the 10-payment fixture. The
host checks run against three VM trees of one stage: the canonical VM (`baseline`), the
cached pin and the exact pin.

1. `pin_memo.rs` unit tests (the helper alone, no VM): matching modules pass and the next call reads them again
   without rehashing the same allocations; a nonmatching digest and a missing module fail; a read failure
   fails and is not remembered; a later call looks up again and follows the bytes it is given;
   a remembered mismatch stays a mismatch.
2. `synthetic_matrix_is_stable_under_block_stm`. Nineteen cases: the retained parent unchanged
   (first four transactions, and the whole batch) and 17 edits of the state of a copy of it
   (authentication keys, sequence number, expiry, chain id, fee payer balance around the
   maximum fee, a missing holding store, six feature-flag cases, a malformed account). Serial,
   `BothComparison` and parallel-only runs (2, 4 and 8 workers, four repetitions each) must
   agree. The reads that reach the parent state view are recorded for every
   single-transaction block.
3. `exact-pin-census.rs` (host only). The host-only census requires a completed row for every scheduled case.
   Its aggregate counters check native/fallback expectations where specified. The guest
   cannot show this.
4. `native_validation_experiment`: the existing differential of the four fixtures against the
   retained Move outputs, serial and two-worker Block-STM.
5. RV64 execute-only of three fresh guests with the retained SP1 6.10 runner.

#### Results at `ad4ddbdd`

All commands ran offline with cargo 1.97.1. RV64 guests used the pinned SP1 RV64 `rustc`
(1.96.0-dev). The host tests ran in the debug test profile. Stage A holds the canonical VM tree
and the cached-pin tree, stage C the exact-pin tree (and a canonical tree with the same digest).
All host builds used the executor crate of one stage with only the `aptos-vm` path changed
(`--config patch...aptos-vm.path`).

| Check | canonical VM | cached pin | exact pin |
| --- | --- | --- | --- |
| `pin_memo.rs` unit tests | n/a | n/a | 6 of 6 pass |
| `native_validation_experiment`, four fixtures (8 invocations); a missing fixture fails loudly | 8 of 8 pass | 8 of 8 pass | 8 of 8 pass |
| matrix, 19 cases | pass | pass | pass |
| outputs of every case equal to the canonical VM tree | reference | 0 differences | 0 differences |
| serial, `BothComparison`, parallel-only with 2, 4 and 8 workers (4 repetitions each) | equal | equal | equal |
| host-only path counters (`exact-pin-census.rs`) | not available | not available | all cases completed; totals checked for cases with native/fallback path expectations |

The canonical graph, built from the upstream `aptos-vm`, gives the same outputs and the same 83
read sequences as the canonical VM tree of the stage.

Reads that reach the parent state view were recorded for 83 single-transaction blocks and
compared with the canonical VM run (`compare_adoption.py`):

| Class | Blocks | Where |
| --- | ---: | --- |
| identical sequence | 8 | the two cases where the dispatch features keep the native path off |
| same key set, different order or repeats | 31 | native success paths and a native prologue that returned to Move after reading |
| overlay reads more | 43 | module keys only: the pin check reads up to 17 pinned modules on paths where Move stops before it loads them (rejected prologues) |
| overlay reads less | 1 | the kept abort of the 11-transaction batch: Move loads `0x1::guid` to prepare the account type, the native path does not |

The host census requires every scheduled case to complete before the run can pass.
It records per-case totals, not a guest trace.

No resource, resource group or table key differs in any block. So equal outputs here do
not mean equal ordered reads: on every native success path the order differs, and the module
read set differs on rejected paths and on one kept abort. The exact pin adds no read
difference to the cached pin in single-transaction blocks. The sequence of reads in a
multi-transaction Block-STM block is not observable from outside the block executor.

RV64 execute-only with the retained SP1 6.10 runner (SHA-256
`263ff2848393635737bf62b27895ad12286786c62e580899d1db557379fb95eb`), built from the
`ad4ddbdd` archive with the commands under Reproduction. All three guests exit zero on the four
fixtures and their 256 public bytes equal each other and the historical public values.
These are new builds. Their counters are not comparable with the older tables above, because
the executor sources changed between those revisions and `ad4ddbdd`.

| ELF | SHA-256 |
| --- | --- |
| canonical VM (`build_guest.sh --baseline`) | `e58b5c839e42a4abe51f04b5978eaee5111406e8d2e9f62f331d3bd4b824900d` |
| cached pin (`build_guest.sh`) | `c051dea097749bbe8c35b922411902050baebb0fc8e93b906d1e83d01a8325ee` |
| exact pin (`build_guest.sh`, stage from `prepare.py --exact-pin`) | `ab1b8828e110829823207d9a597759b9bcccae97398900ccf75698224a6a3834` |

| Fixture | Canonical cycles | Cached cycles | Exact cycles | Canonical PGU | Cached PGU | Exact PGU |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 payment | 34,332,336 | 31,879,475 | 31,956,014 | 40,858,646 | 39,075,807 | 39,158,747 |
| 10 payments + withdrawal | 87,543,029 | 71,164,281 | 72,161,707 | 91,189,475 | 76,864,256 | 77,795,124 |
| 100 payments | 574,385,453 | 429,986,149 | 439,250,397 | 552,991,491 | 421,548,477 | 430,104,271 |
| 1 payment + withdrawal | 40,251,144 | 36,765,059 | 36,937,199 | 46,533,903 | 43,885,648 | 44,057,072 |

At 100 payments the cached pin saves 25.14% cycles and 23.77% estimated proving gas, the exact
pin 23.53% and 22.22%. The exact pin costs 9,264,248 cycles (2.15%) more than the cached pin
there, about 93,000 cycles per payment. These are executor counters, not proof generation.
Each ELF was built once; bit-reproducibility of these builds was not checked.

A later clean source stage at `97a5b0f6` reproduced the exact-pin VM tree
(`ad20108d4a1e…`) but built a different research ELF (SHA-256
`613232ce79df18032ef14920a38cb5357852f93f198b3facba3e3e955167acd8`). All four 256-byte public outputs matched their
historical references. For 100 payments the rebuild measured 439,172,865 cycles
and 429,918,853 estimated PGU, compared with 439,250,397 and 430,104,271 above.
The difference has not been attributed. A fresh build at `a6705bee`
used the corrected pin-memo wording and host-only coverage checks. Its ELF was
`b7dab9bdefa3b760a9127d1a7ad5d24d1744d46da1ed40ea09de63349100654e`; all four public
outputs still matched. At 100 payments it measured 439,132,083 cycles and
429,888,478 estimated PGU. Do not use matching public bytes as a claim of
bit-identical builds or identical cost. No program key was changed.

The retained historical ELFs `3d013659…` and `46f9ce9b…` were rerun with the same runner. Their
counters and public bytes equal the older tables above and the older evidence JSON.

The helper remembers the result of a digest comparison for one immutable byte
allocation at a fixed module index. Its only VM caller supplies the same static
digest list on every call. It is not a cache for callers that change pin policies.

The committed delta uses zero-context hunks against the digest-checked input VM tree.
The recorded build used a context-bearing patch (SHA-256 `aa12d8aba05153f67bbb8746aceb6fd64842bfbf522cec256d413fbead87dd08`)
with the same source tree used in the `97a5b0f6` rerun. The current source-tree
pin also includes a wording correction about the memoized comparison result and a
helper test rename. The recorded ELFs remain identified by their own hashes.

#### Reproduction of the checks

Run from the repository root. Prepare each stage from the committed checkout; it includes
the test sources. Use a distinct output directory and the binary Cargo built for each VM.

```sh
# The decision helper alone (no VM, no fixtures).
rustc --edition 2021 --test proofs/chain184-native-validation-experiment/pin_memo.rs -o /tmp/pin_memo_tests
/tmp/pin_memo_tests

python3 proofs/chain184-native-validation-experiment/prepare.py "$APTOS_CHECKOUT" "$REGISTRY_ARCHIVES" "$STAGE_A"
python3 proofs/chain184-native-validation-experiment/prepare.py --exact-pin "$APTOS_CHECKOUT" "$REGISTRY_ARCHIVES" "$STAGE_C"
proofs/chain184-native-validation-experiment/build_guest.sh "$STAGE_A" "$SP1_RUSTC" --baseline
proofs/chain184-native-validation-experiment/build_guest.sh "$STAGE_A" "$SP1_RUSTC"
proofs/chain184-native-validation-experiment/build_guest.sh "$STAGE_C" "$SP1_RUSTC"

# One host build per VM tree, always from the crate of one stage. Add
# `--test native_validation_census` for the exact-pin tree only.
ROOT=$PWD
cd "$STAGE_C/crates/ranvier-aptos-executor"
for vm in "$STAGE_C/.chain184-guest/aptos-vm" "$STAGE_A/.native-validation/aptos-vm" "$STAGE_C/.native-validation/aptos-vm"; do
  cargo +1.97.1 test --offline --test native_validation_experiment --test native_validation_adoption --no-run \
    --config "patch.\"https://github.com/aptos-labs/aptos-core\".aptos-vm.path=\"$vm\""
done

# Each binary writes its matrix report into a new directory.
RANVIER_CHAIN184_BATCH_DIR="$REFERENCE_ROOT/batch-10" RANVIER_NATIVE_ADOPTION_OUT="$OUT/exact" \
  "$ADOPTION_BINARY" --ignored --test-threads=1
python3 "$ROOT/proofs/chain184-native-validation-experiment/compare_adoption.py" "$OUT/baseline" "$OUT/cached" "$OUT/exact"
```

The canonical graph compiles the two test files too: `cargo +1.97.1 test --locked --offline
--manifest-path crates/ranvier-aptos-executor/Cargo.toml --test native_validation_adoption --no-run`.

### What stays open

- **Block-STM read summaries.** The per-transaction read sets that Block-STM validates are not
  observable from outside the executor. The checks above compare outputs for serial and
  2-, 4- and 8-worker runs, and state-view reads of single-transaction blocks. A comparison of
  captured reads needs an instrumented research executor. Not done.
- **Ordered reads.** Not equal on native success paths, and the module read set differs on
  rejected paths and on one kept abort (table above). A witness generator must run the overlay
  that the guest runs, or witness closure can fail on blocks like these. The overlay was not
  changed to read in Move's order.
- **Module tracking in parallel Block-STM.** That Block-STM records and validates the module
  reads of the exact pin is a code reading, not a measurement. No run changes a framework
  module, so nothing here is evidence about speculative module dependencies or about a
  framework change inside a block.
- **Errors from native reads.** The native checks, the exact pin and the cached pin turn any
  resolver or module-storage error into "run Move". In parallel Block-STM such an error can be
  a speculative signal. For resource reads the executor sets a failure flag on the
  transaction's captured reads before it returns the error (`view.rs`, dependency halt and delta
  failure), so a swallowed error still fails validation. Resource-group reads, which the native
  path uses for stores, return the error without a flag (`view.rs`, group size and group tag
  reads). There the fallback read must meet the same halt, and no documented contract says it
  does. Until a source-supported contract exists, swallowing these errors is a reason against
  production adoption. It was not exercised: no run injects a halt or a storage error.
- **Error ordering.** Every status in the matrix equals the canonical VM's, because a failed
  native check always hands the exact error to Move. Equal statuses on single-fault cases are
  not a proof of parity when several checks fail at once.
- **Matrix coverage.** Not covered: permissioned and abstract signers, concurrent balances,
  storage refunds, arithmetic overflow, sequence numbers near 2^63, and multi-agent, script or
  orderless shapes (these need transactions signed with new keys). The unsupported-shape paths
  are covered only through dispatch features and malformed or missing state.
- **Scope and identity.** The overlay still does not enforce the chain-184 workload scope; the
  batch adapter does. No proof, program key, settlement verifier or node was touched. Each guest
  was built once, and bit-reproducibility was not checked. The exact-pin guest is an
  executor measurement, not a qualified program. Hosted CI did not run (Actions budget).
- **Other guests.** The general v3 guest does not use this overlay; nothing here changes that.


## Limits before adoption

- No proof, program key qualification, settlement verifier change or native-node
  activation. A production change must make native and guest semantics agree.
- When the patch is present, both native paths are compiled in. They check the
  transaction shape and VM dispatch features before attempting the optimization.
  The experiment does not independently enforce the chain-184 workload scope;
  only the batch adapter does (see Adoption diagnostics).
- The first framework pin decision (including a mismatch or read failure) is
  cached on the VM. It is not keyed to the state root, module versions, or a
  framework update. A cached match is unsafe when those modules can change;
  adoption would require binding or invalidation reviewed against Block-STM.
  A decision reached on one view of mutable modules must not be reused on another
  view. The opt-in exact-pin variant decides again from the modules of the current
  view on every use (helper tests in `pin_memo.rs`). The batch adapter already
  rejects any block that writes a module or the profile. Block-STM tracking of the
  module reads is a code reading, not a measurement.
- An unsupported shape or a failed native check delegates to Move. Native reads
  can already have occurred when falling back, even if no effects were recorded.
  Matching public bytes and witness closure do not prove equal ordered reads,
  per-transaction Block-STM read summaries, or error ordering. Measured at
  `ad4ddbdd` on 83 single-transaction blocks: no resource, group or table key
  differs, the read order differs on every native success path, and module keys
  differ on rejected paths (43 blocks read more) and on one kept abort (1 block
  reads less). Per-transaction Block-STM read summaries were not measured.
- Native reads, the exact pin and the cached pin turn resolver and module-storage
  errors into "run Move". No source-supported contract says this is safe for
  Block-STM speculative signals; resource-group reads return them without a failure
  flag. This is a reason against production adoption (see What stays open).
- The synthetic matrix of 19 cases covers authentication keys, sequence numbers,
  expiry, chain id, fee payer balance at the boundary, a missing holding store,
  six feature-flag cases and a malformed account. It does not cover permissioned
  or abstract signers, concurrent balances, refunds, overflow, or multi-agent,
  script and orderless shapes. Lazy account creation is covered only as far as the
  fixtures and the feature cases reach.
- The current-integration measurements above cover the retained chain-184
  payment fixtures only. The generic v3 guest (`proofs/general-move-v3`) does
  not use this overlay, and no adoption there has been measured or proposed.
