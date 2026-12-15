<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Chain-184 batched settlement prototype (local only)

Host-side, value-free prototype for
[`docs/design/BATCHED-SETTLEMENT.md`](../../docs/design/BATCHED-SETTLEMENT.md).
Not proof-eligible, not an accepted head, no L1 authority.

## Pieces

- `crates/ranvier-aptos-executor/src/wire/chain184_batch.rs` — generalized
  N-transaction batch over one sparse witness with one VM/module cache; a kept
  abort is recorded with its fee and never aborts the batch; discard/retry
  outputs fail the batch.
- `examples/chain184_batch_fixture.rs` — reconstructs the strict-zero chain184
  lineage (two system deposits, five setup transactions) with a large-budget
  capability, signs an N-payment batch with one deliberate mid-batch abort,
  and retains the full-state reference outputs and post state.
- `examples/chain184_batch_replay.rs` — iterative sparse-witness capture for
  the whole batch, byte-equal output/root equivalence against the full-state
  reference, and negative controls (reorder, tampered signature, missing
  opening, extra opening, wrong root). Writes the witness and the local
  guest-measurement pins.
- `tests/chain184_batch.rs` — integration test over the captured witness
  (mid-batch abort recorded with its fee, later payments still succeed, fee
  totals aggregate); runs when `RANVIER_CHAIN184_BATCH_DIR` points at a
  fixture directory, otherwise skips.
- `proofs/chain184-batch-draft/` — cycle-measurement guest.

## Run

```sh
cd crates/ranvier-aptos-executor
cargo +1.90.0 build --examples
python3 ../../qualification/chain184-batch/run_batch_prototype.py <EVIDENCE_DIR>
```

The supervisor needs the retained local artifacts (strict-zero chain184
genesis, materialized Ranvier framework, sender/sponsor fixture keys); it
copies the framework into the evidence directory and never writes into the
retained locations. Outputs: per-batch fixture directories, witnesses, pins,
and `report.json`.

Without the retained keys, the same two binaries run in dedicated test-identity
mode: rebuild the genesis with `RANVIER_CHAIN184_TESTLINEAGE=1 cargo run
--example chain184_strict_zero_genesis -- <bundle> <out>`, then pass `auto auto`
as the key arguments to `chain184_batch_fixture` and set
`RANVIER_TESTLINEAGE_SEED` for a reproducible identity. Keys are written 0600
into the artifact directory. The mode records and re-checks the lineage's own
digests and leaves the default pins fail-closed when the variable is unset; see
`proofs/chain184-batch-draft/README.md` for the identity-bound pins that still
limit a fresh lineage.

## Recorded local run (2026-12-05)

Evidence directory
`/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/batch-settlement-evidence`
(generators, replays, profiles, `cycle-profile.json`, full-suite test log).
All three sizes pass with byte-equal outputs and post roots; the N=10/100
batches carry one mid-batch kept abort (204) recorded with its fee while
every later payment succeeds. Cycle table and linear fit are in
`docs/design/BATCHED-SETTLEMENT.md`. The batch guest ELF was built with
`build_batch_guest.py` and profiled with `profile_batch_guest.py` (plain
execute on the existing `ranvier-cycle-profile` binary; no prover).

## Adapter boundary control (2026-12-15)

Host-side verification of the adapter contract on a machine without a system C
toolchain. The executor crate and its test targets were built with rustc and
cargo 1.100.1 through a `zig cc` 0.13.0 wrapper (`CC`, `CXX`, `AR` and the
`x86_64-unknown-linux-gnu` linker), which supplies the C dependencies that
`blst`, `blake3` and `clear_on_drop` compile.

- `cargo test --lib -- --test-threads=1`: 107 passed, 0 failed, 1 ignored after
  this change. The same suite in parallel failed once on
  `wire::chain184_sparse_alpha::direct_read_tests::authenticated_parent_cold_and_assumed_warm_outputs_match`,
  which passes alone and serially, so the parallel failure is a shared-cache
  interaction in this environment and not a result of these edits.
- `cargo test --lib`: 107 passed, 0 failed, 1 ignored.
- `cargo test --tests`: 32 test targets in all, the library test target plus
  the 31 integration binaries. 188 passed, 0 failed, 11 ignored, so the library
  total above is part of that sum. Targets that need retained evidence skip
  with an explicit message; nothing failed.
- `cargo test --doc`: no doc tests, `test result: ok`.
- `cargo test --workspace` at the repository root, which excludes this crate:
  315 passed, 0 failed, 1 ignored across 26 targets.
- `cargo fmt --all --check` passes at the repository root and in the crate.
- `cargo clippy --lib`: one warning, `clippy::map_or_identity` at
  `src/wire/chain184_sparse_alpha.rs:634`, which predates this change and is
  not in `chain184_batch.rs`. `-D warnings` fails on that existing lint.

The new control drops `0x1::reconfiguration::Configuration`, a row the replay
guard never reads before execution and that the VM environment fetches as an
optional config, so the batch completes with the missing opening recorded and
only the final closure check rejects it. Removing that check makes the same
witness return an observation with post root `a160f32c...`.

- `cargo build --example chain184_batch_replay --example
  chain184_prepared_batch_replay` builds both binaries, and both start.

The example capture and equivalence workflows now run against a rebuilt lineage;
see `proofs/chain184-batch-draft/README.md` for the full record. In summary:

- The strict-zero chain-184 genesis was rebuilt in this environment from pinned
  sources: materialized framework source map SHA3-256
  `01a5a7a8...`, combined bundle `6d3af271ca05f3b04ac7d0ce924d5e55b85fbc8d10e3db8abce377c75ebf8384`,
  genesis root `6b850dae...`, parent SHA3-256 `927b5d84...`, framework digest
  `1f6d96ba...`, 237 slots.
- A dedicated test identity (`RANVIER_CHAIN184_TESTLINEAGE=1`, generated keys
  written 0600 next to the artifacts, never committed) produced a 10-payment
  batch with one kept abort and one withdrawal, and the ordinary capture loop
  converged to a 71-row witness in 36 rounds with one pruned row, byte-equal
  outputs and an equal post root.
- Both replay examples now report capture and pruning counters and run an
  explicit pruning control; see the evidence section linked above for the exact
  numbers.

The shipped pins remain identity-bound, so the retained-lineage capture is still
the only input that can reproduce the pinned statement: the Alpha FA metadata
address is a constant in `checked_conversion_keys`, the prepared replay pins the
published module bytecode, and the prepared capture seeds a deposit-cursor row
the measured replay does not read. With the ordinary pins matched to the freshly
generated lineage (a local diagnostic, reverted before commit) the integration
test below executes instead of skipping: 1 passed, 0 failed in 0.67s.

## Fixture regeneration: ordinary and prepared

`chain184_batch_fixture` and `chain184_prepared_batch_fixture` do not share
generation inputs, and the ordinary recipe cannot produce the prepared fixture.

- Ordinary: strict-zero genesis `927b5d84...`; extra inputs are the materialized
  framework tree and the batch package directory it holds; generator
  `chain184_batch_fixture`; replay context `epoch=0, height=0`.
- Prepared: prepared genesis `0a471cf3...`, projected from the ordinary
  strict-zero parent and the recorded version-7 setup post state
  `ab7a6806...`; extra inputs are the two-record deposit input (whose
  `pre_state_root` is the prepared genesis root) and the setup-transaction file
  that carries the publish payload; generator `chain184_prepared_batch_fixture`
  (only `COUNT=1`, no abort, `WITHDRAW>0`); replay context `epoch=7, height=2`
  with a `0x1::tao_deposit::Consumed` read, and module pins `636a4b6d...`
  (`fixture_alpha`) and `5f3aa2f0...` (`payment_vault`).

Both need the retained owner and payer private keys (`0x76aaf2a5...`,
`0x9c385f8b...`), which are deliberately not in this repository.
