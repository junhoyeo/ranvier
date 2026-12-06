<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Local diagnostic evidence

These results are finite diagnostics, not proof of verifier equivalence or
production qualification. The measured snapshot is `a887cd334480674bd08dd6b3805fc09e6cfe09ff`
on `perf/acquires-cached-lookup`, not this main-based port. The generic guest
and its binding are absent from this branch. The verifier overlay differs between these snapshots only by modification notices
in the two changed upstream source files. The harness is included here, but the
frozen evidence below used harness commit `1d2f976a6cc268b00a21cd5d26c389ffc094ddd8`.

## Upstream suites

Aptos upstream `e33e3c1b9e8c4780b488df66fed58ee990de8b16` was checked out
separately for baseline and patched runs. The patched checkout differed only in
`acquires_list_verifier.rs` and `code_unit_verifier.rs`, copied from `a887cd3`.
Both used Rust and Cargo 1.90.0, identical upstream Cargo.lock SHA-256
`dab20658314b21e91124432a73ceedb04aa36022a0bdf2216c7e64e9741ed011`,
separate targets, two build jobs, incremental compilation off and nice 10.

`cargo test --locked --offline -p move-bytecode-verifier -p move-bytecode-verifier-invalid-mutations -p bytecode-verifier-tests -p bytecode-verifier-transactional-tests`

With `RUST_MIN_STACK=16777216`, both exited zero: 465 passed and one ignored.
With the default stack, both aborted on the upstream `garbage_inputs` test with
stack overflow. Logs are retained locally under
`/Users/junhoyeo/ranvier-worktrees/acquires-upstream-{baseline,patched}[-stack16]-a887cd3.log`.

## Differential diagnostics

With the default and unbounded verifier configs (which are identical here and
are not production configs), separate binaries compared full accessible error
details over 436 diagnostic rows (218 module paths), 10 generic rows (5 paths),
6 malformed rows (3 paths), and 46 captured-workload rows (23 paths), with no
reported differences. Each path was checked under both identical profiles. Among 69 pool
mutation attempts, 62 reached their intended status and seven rejected
otherwise. The 20 CLMM and three asset modules are hash-matched compiler build
outputs for a workload, not independently extracted signed payloads. Finite
coverage does not establish equivalence. Required invalid cases and a
production-derived config remain incomplete.

Local evidence is at `/Users/junhoyeo/ranvier-worktrees/evidence-verifier-diagnostic-1d2f976`:
`build-provenance.json`, the inventories, run receipts and comparison logs
record the input and tool hashes. Baseline executable SHA-256
`1660b33939947247429044e7cf642c848bc64f2086e52f1a80a1e88d2a1359cc`;
patched executable SHA-256
`fe28348abd9259bc494e2175f1906bb9a1119c53c4a767273bb57e460d91a4d0`.
Normalized non-verifier dependency graph was equal; builds used Rust 1.90.0,
two jobs, nice 10 and incremental off.

## Whole-guest measurements on the separate WIP snapshot

These are local whole-wrapper execution costs, not proof costs or production
fees. Both hosts returned output equal to each other and to the pinned native
comparator. Both runs used the same captured inputs; witness closure passed.
The counts are function definitions in the generated fixture.

| Functions | Original PGU | Patched PGU | Original clocks | Patched clocks |
|---:|---:|---:|---:|---:|
| 100 | 149,881,028 | 137,727,333 | 111,998,300 | 99,775,932 |
| 500 | 556,157,539 | 150,582,840 | 519,071,343 | 115,417,713 |
| 1,000 | 1,793,571,377 | 166,501,687 | 1,751,752,262 | 134,780,241 |
| 2,350 | 8,321,015,026 | 185,328,034 | 8,282,719,913 | 178,420,364 |

Original ELF SHA-256 `71e0f82f21f66540021dd5d7a7b9bbeeb0013e00caec1d46c70713dd9d3f7aac`;
patched ELF SHA-256 `fd54bf7d489fd885893aa0dfde14ede5c0caf3af54a2e17c38f43e0057fedc1b`.
Gas host SHA-256 `5fb25308ac47e73aa9ea88007606c127189e886a46f44759096835acff37d462`;
clock host SHA-256 `f9ebcb3492b9e243608afaaea8c1eae73c6daeb0e3e6d507a97578cc72e9e635`.
Inputs, hashes and logs are retained locally under
`/Users/junhoyeo/ranvier-worktrees/evidence-publish-cal-29485ce`. Its
`FIXED-RERUN.md` is the runbook for the 1,000- and 2,350-function cases;
logs for all four cases are adjacent in that directory.
The same host-side input artifacts must be independently pinned; a separate
host calibration tool change exists between the measured source revisions.
The 100- and 500-function reruns also matched the pinned native comparators.
Original comparator confirmations are retained in the session transcript only.
A later offline repeat checked all 16 retained outputs (original and patched,
four cases, both hosts) against the pinned native comparators. This was not a
fresh guest execution. Its command, exit, input and output receipts are in
`comparator-repeat-receipts/receipts.json` under the evidence directory above;
SHA-256 `b864e096f39e033e7fb876f2fcb3e3cf8c78dfbeaa6aa11c4750d36a68e29670`.
The fixture metadata, transaction and constant lengths vary with function
count, so the measurements do not isolate that variable. Guest logs retain an
insecure RNG warning; no entropy claim or proof is made.
