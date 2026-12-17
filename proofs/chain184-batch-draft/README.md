<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Chain-184 batched settlement draft guest — source only

Unbuilt and untested; **not proof eligible**. Cycle-measurement guest for the
batched settlement design (`docs/design/BATCHED-SETTLEMENT.md`): it reads one
sparse witness, one canonical N-transaction signed vector and one BCS pins
input, derives the effective verifier identity from authenticated config rows,
and executes via `chain184_batch::execute_batch_assuming_verified_parent`
(one VM/module cache for the whole range). This is an explicit measurement
assumption: the caller-supplied root does not prove previous verification.
The ordinary `execute_batch` entrypoint is cold by default.

Witness closure is enforced inside the adapter. `execute_batch_inner` runs
`WitnessState::ensure_no_extra` before it returns an observation, for both
entrypoints, and wraps a failure with the context
`witness closure at the adapter boundary`. A witness with a recorded missing
opening fails as `state witness read was missing`; a witness carrying a row
that execution never read fails as `unused witness row`. Neither can produce
an observation. A shipped row whose value is `None` is an authenticated
absence, not a missing opening, and stays legal. The guest keeps one extra
`ensure_no_extra` call as a redundant assertion; the adapter is what makes an
observation conditional on a closed witness. The guest commits batch public
values (domain, parent root, post root, final version, count, kept count, fee
totals, outputs SHA3) only after the adapter accepts the witness. A failing
transaction is recorded with its fee; the batch never aborts on a kept abort.

The pins input is a **local-only measurement convenience**: a qualified batch
guest takes lineage pins from contract-checked context, never from a caller.
Do not treat any run of this guest as a statement, an accepted head or
authorization.

## Build and profile (local only)

```sh
cd proofs/chain184-batch-draft
# Build with the shared RV64 guest toolchain and target dir (see the guarded
# recipe used for the settlement-draft ELF).
cargo +1.97.1 build --release --offline --target riscv64im-succinct-zkvm-elf

# Profile one batch (witness, signed vector, pins as consecutive stdin inputs):
/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/cycle-profile-ci8i1r27/target/release/ranvier-cycle-profile \
  target-path/ranvier-chain184-batch-draft WITNESS.bcs TRANSACTIONS.bcs PINS.bcs
```

Inputs come from the host-side prototype:
`crates/ranvier-aptos-executor/examples/chain184_batch_fixture.rs` (generator)
and `chain184_batch_replay.rs` (sparse witness capture). The capture loop adds
an opening for every key the adapter records as missing. Because the adapter
rejects a surplus row at its boundary instead of returning an observation, the
loop treats that rejection as its pruning signal: it drops the rows execution
did not read and retries, so a successful capture already means the witness is
minimal. `chain184_prepared_batch_replay.rs` follows the same contract. No
prover, key or network is involved in either step.

## Adapter boundary controls (2026-12-15)

`chain184_batch::replay_sequence_tests` holds the boundary contract as two
separate controls, because only one of them exercises the final closure check.

- `a_witness_gap_never_yields_an_observation` keeps the pre-read rejection.
  It drops the agent account row, which `execute_batch_inner` reads through
  `parent_sequence_of` before execution, so the gap fails as a witness read and
  is asserted not to carry the boundary context.
- `a_missing_witness_after_pre_read_is_rejected_at_the_adapter_boundary` drops
  `0x1::reconfiguration::Configuration`. The replay guard's sequence reads
  still resolve, and the VM environment fetches that config through
  `fetch_config_and_update_hash`, whose `ConfigStorage` read discards the
  storage error and defaults the reconfiguration timestamp, so the missing
  opening is recorded while execution completes. The control requires the
  adapter to reject it with both `witness closure at the adapter boundary` and
  `state witness read was missing`, and requires exactly that row in the
  missing ledger. A dropped-row scan of all 59 shipped rows of the
  `chain184-batch-warm` fixture found this row, the `0x1::keyless_account`
  module row and its group row as the only rows that reach the boundary; every
  other row fails earlier as a read error, a pre-read miss or a non-kept VM
  status.

With the boundary call removed, the same dropped witness returns an
observation whose post root is the pinned
`a160f32c073480cf59701d42b19d8fba39ca9f0e9ed02e6fa941cf215fdde480`, so the
control fails on the adapter guard itself instead of on an earlier read.

The example capture loops were not executed for this change in the previous
revision of this document. They now are: the strict-zero chain-184 genesis was
rebuilt from pinned sources in a Linux environment, a fresh-identity lineage
was generated by the dedicated test-identity workflow, and the pruning and
retry branch was exercised with explicit counters. The retained-lineage
capture artifacts (`parent.bcs`, `transactions.bcs`, `outputs.bcs`,
`poststate.bcs` from `batch-settlement-evidence`) are still absent, so the
byte-equal check on the *retained* lineage remains outstanding. See "Fixture
regeneration requirements", "Reproduced lineage", "Pruning and retry
evidence" and "Identity-bound pins" below.

## Fixture regeneration requirements: ordinary and prepared

Earlier revisions of this file and of `qualification/chain184-batch/README.md`
conflated the two workflows. They do not share inputs, and a reader following
the ordinary instructions cannot regenerate the prepared fixture.

| | ordinary | prepared |
| --- | --- | --- |
| genesis (`parent.bcs`) SHA3-256 | `927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923` | `0a471cf349af5907d95a600769ec7a1ab6b4c03dae5bc50fadedced353bf5647` |
| genesis builder | `chain184_strict_zero_genesis BUNDLE OUT` | `chain184_prepared_genesis BASE SETUP_POST OUT`, applied to the ordinary strict-zero parent (`927b5d84...`) and the recorded version-7 setup post state (`ab7a6806d803aede0492c605a8e57bdd3f0e9373a8613a638f0b6d71f37a997c`) |
| extra inputs | materialized framework tree, plus the batch package directory it contains (builds and publishes `fixture_alpha` and `payment_vault`) | two-record `DepositWitness` input whose `pre_state_root` is the prepared genesis root, plus the setup-transaction file that supplies the publish payload |
| generator | `chain184_batch_fixture GENESIS FRAMEWORK_ROOT PACKAGE_DIR SENDER_KEY SPONSOR_KEY OUT COUNT ABORT_INDEX WITHDRAW` | `chain184_prepared_batch_fixture GENESIS DEPOSIT_INPUT SETUP_TXS SENDER_KEY SPONSOR_KEY OUT COUNT ABORT_INDEX WITHDRAW EXPIRY_SECS`, which only accepts `COUNT=1`, no abort and `WITHDRAW>0` |
| replay | `chain184_batch_replay PARENT TRANSACTIONS OUTPUTS POSTSTATE NEW_WITNESS`, statement context `epoch=0, height=0` | `chain184_prepared_batch_replay ...`, statement context `epoch=7, height=2` |
| module pins | none | `fixture_alpha` `636a4b6d...`, `payment_vault` `5f3aa2f0...` |

Both generators additionally need the owner and payer Ed25519 key files for the
retained lineage (`0x76aaf2a5...`, `0x9c385f8b...`). Those private keys are
deliberately not in the repository, and they are not derivable from the
published public keys.

## Reproduced lineage (2026-12-15, Linux, Rust 1.100.1 + Zig 0.13.0)

The strict-zero genesis itself does not depend on the fixture identities, so it
can be rebuilt and checked from pinned sources without the retained keys:

```sh
python3 tools/materialize_taocoin_framework.py \
  --upstream <aptos-core checkout at e33e3c1b9e8c4780b488df66fed58ee990de8b16> --out <fw>
python3 tools/materialize_combined_taocoin_experiment.py \
  --upstream <same checkout> --out <combined>
(cd crates/ranvier-aptos-executor && cargo run --example ranvier_framework_build -- <combined>)
cargo run --example chain184_strict_zero_genesis -- <combined>/ranvier-test.mrb <genesis>
```

Measured here, every value matching the pins already in this repository:

- materialized source file map SHA3-256 `01a5a7a84f4edf88d942b8b5d99591fe573ce225d66d15b38340c90434b3ebb5`
  (local-test and combined materializations both)
- local-test bundle `5331b058260b0abe589e5a88b6c1085cc71096ebf0788161e0240bd65c40139c`
- combined bundle `6d3af271ca05f3b04ac7d0ce924d5e55b85fbc8d10e3db8abce377c75ebf8384`
- genesis state root `6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26`,
  encoded parent SHA3-256 `927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923`
- framework digest `1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf`,
  features SHA3 `20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316`,
  gas schedule SHA3 `55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc`, 237 slots

The remaining gap on the retained lineage is therefore the capture artifacts and
the two private key files, not the framework or the genesis.

## Dedicated test identities (`RANVIER_CHAIN184_TESTLINEAGE=1`)

The strict-zero builder records local digests for the ordinary generator. It
writes `<out>/lineage.json` next to `parent.bcs`, keeps the default pins intact
when the variable is unset, and generates strictly local fixture keys:

```sh
RANVIER_CHAIN184_TESTLINEAGE=1 cargo run --example chain184_strict_zero_genesis -- <bundle> <genesis>
RANVIER_CHAIN184_TESTLINEAGE=1 RANVIER_TESTLINEAGE_SEED=<64 hex> \
  cargo run --example chain184_batch_fixture -- <genesis>/parent.bcs <framework> <package> auto auto <out> 10 5 1
```

`auto` writes `owner.key` and `payer.key` with mode 0600 into the artifact
directory (random from `/dev/urandom` unless `RANVIER_TESTLINEAGE_SEED` is set),
and the package manifest's `ranvier` address is rewritten to the generated
owner so the modules publish under that identity. Generated keys are never
committed and never belong in `fixtures/`.

A run with seed `000102...1e1f` produced:

- owner `0x8874d5a0fa6e394c46f709b26157efdb7d69a7e928a490b6a30ed74b14cf7985`,
  payer (fee payer) `0xebbc6aa94b99b4ba8e3cbf56bc19530d121acd4badb00e5bf81d6015c3d5ec82`
- parent version 7, root `2c1f7be2b02f35b2c1d503fad05e466e6d28d52924ac01ec46be7ef26f08f329`;
  post version 18, root `042b32c33dc60e9f343254a0809a9924cbd3557aae8e04081a27201223ec92e5`
- 11 transactions (10 payments, one kept abort `204` at index 5, one withdrawal of
  40,000 rao), transactions SHA3-256 `19298c718ea939c74d4e4123593d3c40a866f7f1a5fb57217bb7d33df83a2aaf`
- witness 71 rows, 54 present and 17 authenticated absences, 198,845 bytes,
  SHA3-256 `e592740259064e9314f318166138942a5bbd96b3e948bd650b3a57e473ca897b`
- replay outputs SHA3-256 `67dfb9f68fad8c55a2d4820bd8a1a96ad507ee8811d902105e946d5fc855d471`

## Pruning and retry evidence

A converged capture does not by itself show that the prune-and-retry branch ran,
so the capture loop now reports `capture_rounds`, `capture_prunes` and
`capture_pruned_rows`, and both replay examples run an explicit pruning control
after convergence: they add three authenticated openings for parent slots the
batch never reads, require the adapter to reject the surplus at its boundary,
run the same prune-and-retry step, and require convergence back to exactly the
minimal row set.

On the lineage above the ordinary replay reported `capture_rounds = 36`,
`capture_prunes = 1`, `capture_pruned_rows = 1` (a seeded row execution did not
read) and a pruning control of `injected_surplus_rows = 3`, `prune_rounds = 1`,
`pruned_rows = 3`, `converged_rows = 71`, with byte-equal outputs and an equal
post root against the full-state reference.

## Identity-bound pins and reproducible host replay

After the materialization and bundle build above, run this from the repository root.
Use a fresh output directory outside the checkout.

```sh
python3 qualification/chain184-batch/run_test_lineage.py \
  <combined>/ranvier-test.mrb <fw>/aptos-move/framework <new-output>
```

The runner copies the framework and uses the public, disposable seed 00 through
1f. Never fund these identities. It enables both `--features local-batch-fixtures`
and `RANVIER_CHAIN184_TESTLINEAGE=1`. This combination selects an explicit
host-only replay entry point for the two addresses above. Normal execution and
the guest keep the retained Alpha address. The diagnostic path pins Alpha to
`fc6a8bc5...` for both conversion checks and authority-write checks.

The prepared builder checks the exact version-7 setup bytes (`732fd5bb...`),
248 slots, 11 normalized slots and 354,560 rao in byte deposits. It produces
the candidate (`8c03d140...`) and a two-record deposit input whose fold matches
the setup prefix. Prepared replay checks both published module digests
(`3119e11e...`, `8df07147...`). Capture now observes only the reads made by
the adapter, so the deposit cursor is included only if execution actually reads it.

| Host run | Transactions | Rows (present / absent) | Rounds | Natural removals | Injected removals | Outputs SHA3-256 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Ordinary | 11 | 71 (54 / 17) | 36 | 1 | 3 | `67dfb9f68fad8c55a2d4820bd8a1a96ad507ee8811d902105e946d5fc855d471` |
| Prepared | 2 | 63 (54 / 9) | 35 | 0 | 3 | `90da7ea84970939bd5ccbfd22401d38beb543723ba682733af01e58c08ce236e` |

Each replay matched the independent full-state outputs and post root. Each
control pruned all three injected rows in one round. The runner checks these
controls, the two post roots, artifact digests and the non-skipped ordinary
integration test before writing `report.json`. Per-example stderr logs may show
a caught Aptos missing-read panic while capture is still collecting openings.
The retained private lineage and a qualified guest proof remain separate checks.
