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

The example capture and equivalence workflows were not run here. The
generators `chain184_batch_fixture` and `chain184_prepared_batch_fixture` need
the retained strict-zero `parent.bcs`
(SHA3 `927b5d84...`), the release bundle and the `sender.key` and `sponsor.key`
fixture key files, which live in the local worktrees named in
`run_batch_prototype.py` and are not in this repository. The owner and sponsor
public keys and their address derivation are published in
`docs/evidence/chain184-prepared-genesis-draft.md`; the private key files are
deliberately not. With the committed `chain184-batch-warm` directory both
replay binaries stop at `Error: No such file or directory` on the missing
`parent.bcs`, before any capture, pruning or equivalence step.
