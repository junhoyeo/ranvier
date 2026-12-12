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
are unchanged. Five portable guards (`test_prepare.py`) cover destination,
checkout and symlink protection plus the research patch identity.

Fresh current-integration RV64 builds with cargo 1.97.1 and the pinned SP1 RV64
`rustc` (1.96.0-dev), `--offline --locked`:

| ELF | SHA-256 |
| --- | --- |
| research (`build_guest.sh`) | `46f9ce9b366399bfdc3b92f5737501c4e87f6681aaf57085453ea4df66aa8c76` |
| baseline (`build_guest.sh --baseline`) | `3d013659e34c5cb28ccd38d6aa23d05cdcac9df9c5f99fc8fdaa76e2ac64e586` |

Under the retained SP1 6.10 mock executor (runner
`263ff2848393635737bf62b27895ad12286786c62e580899d1db557379fb95eb`), both
ELFs exit zero on all four retained fixtures. Their 256 public bytes are equal
to each other and to the historical public SHA-256 listed above for every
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

## Limits before adoption

- No proof, program key qualification, settlement verifier change or native-node
  activation. A production change must make native and guest semantics agree.
- When the patch is present, both native paths are compiled in. They check the
  transaction shape and VM dispatch features before attempting the optimization.
  The experiment does not independently enforce the chain-184 workload scope.
- The first framework pin decision (including a mismatch or read failure) is
  cached on the VM. It is not keyed to the state root, module versions, or a
  framework update. A cached match is unsafe when those modules can change;
  adoption would require binding or invalidation reviewed against Block-STM.
- An unsupported shape or a failed native check delegates to Move. Native reads
  can already have occurred when falling back, even if no effects were recorded.
  Matching public bytes and witness closure do not prove equal ordered reads,
  per-transaction Block-STM read summaries, or error ordering. The host
  serial/parallel comparison covers only the retained fixtures.
- No exhaustive matrix for malformed storage, permissioned/abstract signers,
  lazy account/store creation, concurrent balances, refunds, overflow, feature
  transitions, invalid authentication, expiry or unsupported transaction shapes.
- The current-integration measurements above cover the retained chain-184
  payment fixtures only. The generic v3 guest (`proofs/general-move-v3`) does
  not use this overlay, and no adoption there has been measured or proposed.
