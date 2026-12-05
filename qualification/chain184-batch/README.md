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
