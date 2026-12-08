<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Issue #326: local foundation validation

Validated on an Apple Silicon Mac on 2026-12-08, starting from main
`f7cbf0b1540f8aa2da0567bb0a91d8e3e6d7cd32`. This branch is independent of
PR #324. It implements the first aggregation slice; it does not complete
issue #326's two-child proof or L1 acceptance milestones.

## Implemented scope

- Strict 906-byte v3 transition decoding and a separate 1041-byte aggregate
  codec. Rust and Solidity compose the same independent Python vectors.
- Checked child identity, context/root/version/boundary/head/forced-cursor
  continuity, conservation, cumulative escrow bounds, and ordered commitments.
  Supply arithmetic rejects intermediate addition overflow even when a later
  refund would reduce the mathematical result.
- One native diagnostic replay entry point for arbitrary signed Move bytes,
  cold module verification, serial execution, authenticated sparse roots, and
  immediate-prestate output guards. It rejects surplus witness rows and
  discarded/retry outputs; kept aborts and out-of-gas statuses are retained.
- A source-pinned SP1 6.10.0 aggregator shell and host adapter for compressed
  child proofs. `QUALIFIED_CHILD = None` deliberately prevents admission of
  any current guest. No host-configurable child allowlist is introduced.

The replay fixture is a captured payment. Publish-then-call is not qualified;
the native replay does not emit v3 public values or authenticate all settlement
accounting, DA, external version, and storage-usage assumptions.

## Local checks

Rust commands use `+1.97.1` and `--offline --locked`. Workspace/executor runs
use two build jobs, disabled incremental compilation, and zero development/test
debug info. The executor suite runs serially because VM globals are shared
across tests. The standalone host adapter reuses its normal debug-profile cache.

| Check | Result |
| --- | --- |
| `cargo test --workspace` | 264 passed, 0 failed, 1 ignored |
| Executor `cargo test --lib --tests -- --test-threads=1` | 126 passed, 0 failed, 8 ignored |
| New generic replay tests (included above) | 5 passed |
| New aggregate Rust integration tests (included above) | 9 passed |
| `forge test` in `contracts/tao-proof` | 63 passed, 0 failed, 1 skipped |
| New aggregate Solidity tests (included above) | 10 passed |
| Standalone SP1 host adapter `cargo test` | 12 passed, 0 failed |
| `python3 tools/generate_v3_aggregate_vectors.py --check` | Passed |
| Aggregator RV64 release ELF | Built successfully in 43.64 s |
| Disabled ELF through SP1 6.10.0 interpreter | Expected exit 1; no public output |
| Guest `sp1-lib` / `sp1-zkvm` feature graphs | `verify` enabled in both |
| Core `cargo clippy --all-targets` | Completed with pre-existing warnings |

Strict `clippy -- -D warnings` is not clean: existing warnings in
`alpha_effects.rs`, `sha256.rs`, and `tao_statement.rs` stop that command.
The normal Clippy run also reports existing `tao_statement_wire.rs` warnings;
none originate in the new aggregate implementation. No unrelated lint
cleanup is included.

The independent aggregate vector SHA-256 is
`b4b7a79bc8d94b3c7befe6e3951a5f1a3be41ccf8d8a65d128b2eb0650edb471`.
It uses synthetic statements, not executed Move transactions or child proofs.

The disabled aggregator ELF is 83,400 bytes, SHA-256
`21effb9119d07c75f3cbed0faa7a30c8288b8687afd1a70124e2c9f79a4a3d7e`.
The interpreter stopped with `no generic child is qualified` at 8,130 guest
steps and wrote no public-value file. Because the source identity is `None`,
the optimizer can eliminate the recursive path: these results establish
compilation, feature selection, and rejection only, not a running verification
syscall or a successful recursive proof.

Host tests use synthetic SDK compressed proofs to exercise two-child input and
proof ordering, mismatched raw public values, a substituted machine key,
incompatible circuit version, Core-proof rejection, and the disabled source
identity. These are adapter tests, not cryptographic proof verification.
The host adapter test is also wired into the existing native CI job.

Targeted Rust/Foundry formatting, workflow YAML parsing, and `git diff --check`
passed. The repository-wide formatter is not used as a clean-baseline claim;
pre-existing module-index ordering remains outside this change.

Local full logs are retained under
`/Users/junhoyeo/ranvier-worktrees/defi-pr324-evidence/`:
`326-workspace-final.log`, `326-executor-final.log`, `326-forge-final.log`,
`326-clippy-final.log`, `326-clippy-warnings.log`,
`326-aggregator-host-final-success.log`,
`326-aggregator-features-lib.log`, `326-aggregator-features-zkvm.log`, and
`326-aggregator-disabled.{log,json}`. The RV64 build log/result are retained
under `sp1-precompile-325-evidence/` with prefix
`proofs_settlement-aggregator_Cargo.toml-326-final.rv64-`.

## Qualification boundaries

There is no qualified generic 906-byte producer, genuine two-child recursive
proof, aggregate Groth16, aggregate L1 admission, or GPU/cost measurement in
this change. The Solidity library is pure encoding/composition logic and
cannot advance a vault or move funds.

The separate fresh payment Groth16 validation recorded in PR #324 is a frozen
historical regression. It is not evidence for general-v3 or recursive proofs.

GitHub Actions currently cannot start jobs because the repository's Actions
budget is exhausted. Local evidence is reported independently of hosted CI.
See [the implementation sequence](../design/RECURSIVE-AGGREGATION-V3.md) for
the remaining prerequisites.
