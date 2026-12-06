<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Native prologue/epilogue experiment

Status: **measurement branch, not qualified for production or settlement**.
Base: `67ad617`. This experiment replaces successful Move validation and fee
cleanup with Rust for the pinned chain-184 fee-payer shape. Native node defaults
are unchanged; the patch is applied by the draft guest overlay preparer. Host
tests explicitly opt into that same overlay through Cargo's patch configuration.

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
the ELF and input hashes, exact counters, and public-output hashes. The final
guest was rerun after recovery of the interrupted session and reproduced the
earlier combined guest's counters exactly. Both ELFs have SHA-256
`c041a8a368cef72386e41d79c7ee4dae9b099c6ce8932659613fae6a206599f6`.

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

The source patch and reconstructed Aptos VM tree are digest checked. The final
patch was applied with zero fuzz to the pinned metadata overlay and its result
matched the compiled source tree.

## Verification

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
Tests with no `RANVIER_CHAIN184_BATCH_DIR` print a skip message and return; such
an invocation is not fixture-validation evidence.

## Reproduction

Use the documented draft guest build environment and pinned RV64 toolchain in
`proofs/chain184-settlement-draft/build_guest_inner.sh`. Prepare the overlay via
`proofs/chain184-settlement-draft/prepare_overlays.py`, then build
`proofs/chain184-batch-draft` with `--release --offline --locked`. The preparer
refuses to replace an existing generated overlay. Use an isolated checkout or
preserve that directory before rebuilding it.

The following host command applies the experimental VM to the executor tests.
`RANVIER_EXPERIMENT_ROOT` must be an absolute checkout path;
`RANVIER_REFERENCE_BATCH` must point at a retained fixture containing
`parent.bcs`, `transactions.bcs`, `outputs.bcs` and `poststate.bcs`.

```sh
cd "$RANVIER_EXPERIMENT_ROOT/crates/ranvier-aptos-executor"
RANVIER_CHAIN184_BATCH_DIR="$RANVIER_REFERENCE_BATCH" \
  cargo +1.97.1 test --offline \
  --config "patch.\"https://github.com/aptos-labs/aptos-core\".aptos-vm.path=\"$RANVIER_EXPERIMENT_ROOT/.chain184-guest/aptos-vm\"" \
  --test native_validation_experiment
```

This temporary Cargo patch changes the executor lockfile locally. Preserve and
restore its original bytes after the diagnostic run; do not commit the generated
path-patched lockfile. Use a dedicated `CARGO_TARGET_DIR` and `TMPDIR` on a disk
with enough space. This run used the external SSD through
`/Users/junhoyeo/ranvier-worktrees/ssd-build`, with incremental compilation off.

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
- The once-per-VM framework pin decision assumes framework immutability during
  the range. Module publication, framework upgrades and arbitrary payloads are
  outside the measured guest's admitted workload. General execution would need
  a reviewed invalidation/binding mechanism.
- Matching public bytes and witness closure do not prove identical ordered
  reads, per-transaction Block-STM read summaries or error ordering for all inputs.
  The host serial/parallel comparison covers the retained fixtures only.
- No exhaustive matrix for malformed storage, permissioned/abstract signers,
  lazy account/store creation, concurrent balances, refunds, overflow, feature
  transitions, invalid authentication, expiry or unsupported transaction shapes.
- The branch remains based on the recorded historical baseline; it has not been
  rebased or remeasured against newer execution-spec work on main.
