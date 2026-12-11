<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Issue #326: local integration validation

The generic serial Move guest, recursive host and concrete native vault are
implemented on `feat/recursive-aggregation-326`, independently of PR #324.
This report distinguishes executed checks from proof and settlement results.
The execution profile remains provisional and has not received an external audit.
The private-chain deposit → generic execution → two compressed children →
recursive Groth16 → settlement → native withdrawal flow is complete, including
independent verification against stored GRANDPA finality at block 3072.

## Integration checks on December 9, 2026

- One source-pinned generic RV64 ELF executes bind and two consecutive mixed
  application chunks with exact native equality of all 906 output bytes.
  Chunk A consumes a deposit and executes signed publish/open. Chunk B executes
  increase, a kept abort, a storage deletion/refund, and a nested 40,000-rao
  withdrawal. These captures use diagnostic addresses; they are execution
  qualification, not native settlement receipts.
- The final child ELF SHA-256 is
  `e650bfd1d00f7c008d907b385490d6c9eaf71be9e48864e496b9c8380684b6dc`.
  The eight syscall words are pinned in `child_identity.rs`; its L1-form key is
  `0x00322ee92454b3128eb3ebbfe9c3fa1f873d158ea1cddc12782877494ae3ea1e`.
- The enabled aggregate program key is
  `0x00527aca2411687f28f042d9968568258454f9d914b2a5e72f9a79983d55560f`.
  The RV64 build receipt records unchanged source during compilation.
- Source-pinned host tests: 22 passed. Patched executor focused tests: 15
  passed (refund error policy, accounting, fee statements, withdrawals, cache
  environment isolation and forced-prefix commitments). Contract suite: 36 passed using mock
  verifier/transfers; independent targeted contract rerun: 9 passed.
- Forced inclusion: a signed call at sequence 2 and maximum gas 100 produced
  `Keep(Success)` with gas 5. Malformed, invalid-signature, fee-payer and
  over-limit cases advance the authenticated prefix through policy discard.
- Failed deposit regression `[u64::MAX, 1]`: count 2, cumulative 2^64,
  supply u64::MAX and one refund obligation of 1, with native/sparse equality.
- Fresh materialization matches all 293 source hashes. Replaying the compiled
  genesis reproduces `bundle.bcs`, `parent.bcs`, `genesis-changes.bcs` and
  `manifest.json` byte for byte. The application fixture also compiles against
  the final framework with byte-identical module and package metadata. The root is
  `e8dfb7107d87ee20740d5233afd616f079b57fbf7eca5d642fb05079ceeec2f3`.
- A native spec-498/chain-42 Subtensor instance has the real v6.1.0-498 verifier,
  composer and concrete aggregate vault deployed. Deployment is not proof
  acceptance. The actual compressed bind proof completed and passed SDK verification in
  3539.04 seconds (31,016,828,928 bytes peak tree RSS; 44,200,418,816 bytes
  peak footprint). Its 906-byte public-value SHA-256 is
  `3001479017e162eb4bcc44de678ce333b581201f3498c891c0367c38d0af0899`.
  The one-child recursive Groth16 completed in 743.53 seconds, passed SDK
  verification and the actual native verifier call; changed proof/public bytes
  reverted. The vault accepted it at block 702, height 1, with the child hash
  as its head. Replay was rejected. A real 1,000,000,000-rao deposit followed
  at block 703. The first application child's actual compressed proof completed
  in 11,413.56 seconds and passed SDK verification against the native 906 bytes,
  SHA-256 `61659fa948b5dd10f4e546f643acb0b52ab9251e02c84ced213bb3059323223f`.
  Peak sampled RSS was 31,117,475,840 bytes and footprint 46,522,347,968 bytes;
  all input hashes remained unchanged. It consumes the real deposit and executes
  signed publish/open. The second compressed child also completed and passed
  SDK verification, with exact native public-value SHA-256
  `5b20a3d793875045c2378b3e440cfa5076f1362d46be686568447fce55ab80a5`.
  Its original process was suspended after approximately 92 minutes and resumed
  in memory. Active elapsed time was approximately 11,964.75 seconds, including
  a conservative two-second sampling allowance; the original receipt's
  27,765.61 seconds includes the user-requested pause. This is not a persistent
  checkpoint or reboot-recovery claim. Both receipts retain exit code zero,
  unchanged inputs, and peak footprint 45,080,504,000 bytes.
  Stored GRANDPA at block 512 verifies ancestry of deployment blocks
  78, 335 and 336. A later stored justification at block 1024, hash
  `0x5ee1357cc5f3ebfcc5ecb312b539cd476e6d5d438be5af99790856739f99afbf`,
  independently authenticates the bind/deposit parent and post headers. The
  Rust Frontier receipt verifier authenticates their successful execution and
  exact canonical vault/inbox events. Bind admission used 581,537 gas; the
  deposit used 126,945 gas.
- The actual two-child recursive Groth16 completed in 750.48 seconds and
  passed SDK verification, with unchanged inputs and peak footprint
  28,393,366,912 bytes. Its 1041-byte public-value SHA-256 is
  `2c6bc322158737a6b82909ea6eff1c78841cca02f472025ca3880a9be9b199d3`;
  its 356-byte Solidity proof SHA-256 is
  `78aa88622e240f5169ea9570d9c352569c42caee82c312d6a4b65dcf8fedeb09`.
  The real native verifier accepted the proof and rejected mutated public
  values/proof bytes. The vault accepted application heights 2 and 3 at L1
  block **2721**, transaction
  `0xb2c542b5c4deb363b1ef74c7ff5d6955e665b0f28d1fc110323b71de2ff10961`,
  using 782,193 gas. A claim at block **2722**, transaction
  `0x89a6f4acbe5e6b3da423dc528247e4bc188efca8a05fc9746883507c38228e4e`,
  used 138,326 gas and paid **40,000 rao** to the public development Alice
  account. A repeated claim was rejected through an RPC call. Stored GRANDPA
  at block **3072**, hash
  `0x855b5d130d3d3162484cb21fd47c2d33a76fb4fc81b5d8df5bb064bff1d15426`,
  now independently authenticates bind, deposit and aggregate receipts and the
  payout's parent/post state roots. Frontier receipt verification confirms the
  successful claim and exact `OutboxPaid` event. Authenticated storage proofs
  establish beneficiary balance **1,000,000,000,000,000 →
  1,000,000,000,040,000 rao**, vault balance **1,000,000,500 →
  999,960,500 rao**, both spent nullifiers, and a paid-withdrawal counter of
  **40,000** with other paid counters unchanged. The final vault reserve is
  **999,960,500 rao** = deposited principal **1,000,000,000** − paid
  **40,000** + ED **500**. The verifier also authenticates vault runtime code,
  immutable inbox/ED bindings, and the inbox principal prefix. All four offline
  verification commands were rerun from the retained inputs into fresh output
  directories and produced identical successful results; no transaction or
  proof generation was repeated.
- The real bind and two-child settlement Groth16 proofs are retained as separate
  1041-byte public-value and 356-byte proof fixtures in
  `contracts/tao-proof/test/vectors/recursive-326-{bind,two-child-settlement}.*`.
  The stock v6.1.0 Solidity verifier accepts both and rejects changed public
  values, proof and verification key (two Foundry regression tests passed).
- Offline payout-verifier regressions: eight passed, including
  substituted beneficiary/vault/storage keys, mismatched outbox leaf, false
  compiler storage slot and an oversized prefix inventory. Bind/deposit
  receipt captures rebind the original inputs and signed transaction bytes;
  altered expected events reject. Storage-layout inspection now uses isolated
  offline compiler output/cache directories. Earlier inspection had rewritten
  the pinned vault artifact's source maps and added storage layout, causing a
  full-file hash mismatch despite identical creation/runtime bytecode and
  immutable references. A fresh offline build reproduced the original
  deployment SHA-256
  `1e0aeca2952ce4debd9df354536bee01791a8d4ef5edef76981a7088f07c7f80`
  exactly; restoring it and isolating inspection allowed payout/aggregate
  capture to complete without repeating a transaction. These unit tests and
  raw captures are separate from the successful cryptographic finality,
  receipt and state-membership verification above.

Current local receipts live under
`/Users/junhoyeo/ranvier-worktrees/defi-pr324-evidence/326-integration/`:
`bind-final-sp1-execute-3`, `mixed-profile4-first-sp1`,
`mixed-profile4-second-sp1`, `forced-cases-3.json`,
`genesis-repro-326-1/VERIFICATION.md`, `final-key-setup-1`,
`native-deployment-1`, and `native-bind-compressed-attempt-1`.
The finalized bind/deposit results are in
`finalized-receipts-bind-1024-verified-1/verification.json` and
`finalized-receipts-deposit-1024-verified-1/verification.json`, using
`bind-deposit-grandpa-1/export.bin`. Raw receipt captures ending in `-2`
supersede the preserved `-1` captures whose expected bind event encoding/order
was wrong. The corrected capture checks actual target events immediately;
two portable regression tests cover their encoding and signed-intent binding.
The new real results are in `native-second-child-1`,
`native-second-compressed-attempt-1/resumed-receipt.json`,
`native-two-child-aggregate-1`, `native-two-child-aggregate-attempt-1/receipt.json`,
`native-two-child-evm-verify-1.json`, `native-two-child-submit-receipt.json`,
`native-claim-1.json`, and `native-claim-controls-1.json`.
Raw finality inputs are `finalized-payout-capture-1` and
`finalized-receipts-aggregate-1`; recovery provenance is retained in
`artifact-recovery-1/recovery.json` and `finality-recovery-state.json`.
The final stored export is `settlement-grandpa-1/export.bin`, SHA-256
`41d9c28aa73b4fe9804251f7114c320db069e650dee645f417428d83249ea0ce`.
Verified receipts are
`finalized-receipts-{bind,deposit,aggregate}-verified-1/verification.json`;
the authenticated payout is `finalized-payout-verified-1/verified-payout.json`.
Fresh offline rechecks are retained in corresponding `*-audit-1` directories;
`final-completion-audit.json` records identical results and intact capture
manifests. The raw capture's `verified: false` field remains unchanged: the
separate verifier outputs establish verification, not the RPC capture itself.

Direct generated-VM unit tests could not link the upstream test modules because
its minimized manifest omits their dev-dependencies. The disposable retry was
stopped to preserve disk headroom. Actual native/sparse/RV64 withdrawal and
refund execution checks passed. Solidity formatting reports differences in the
imported prototype sources; deployed source bytes are retained for provenance.
Patch files retain blank context lines required by unified diff syntax; whitespace
checks exclude those `*.patch` files and pass for the implementation sources.

The original foundation checks below are historical evidence for the earlier
commit, not a description of the now-enabled integration.

## Historical foundation scope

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

## Historical foundation checks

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

## Historical foundation boundaries

The original foundation commit did not include a qualified generic 906-byte
producer, genuine two-child recursive proof, aggregate Groth16, aggregate L1
admission, or GPU/cost measurement. Its Solidity library provided pure
encoding/composition logic. The integration checks above supersede that scope:
the generic producer and concrete vault now exist, and real recursive bind and
two-child settlement proofs have been accepted, followed by the native payout.
Independent stored-GRANDPA verification of that final settlement and payout
has passed, completing the private-chain integration gate. This local run does
not qualify a distributed GPU scheduler,
production policy values, or the 2/8/32/64-child performance study.

The separate fresh payment Groth16 validation recorded in PR #324 is a frozen
historical regression. It is not evidence for general-v3 or recursive proofs.

GitHub Actions currently cannot start jobs because the repository's Actions
budget is exhausted. Local evidence is reported independently of hosted CI.
See [the architecture](../design/RECURSIVE-AGGREGATION-V3.md) for the current
integration and remaining qualification work.
