<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Issues and PRs #283–#296: integration ledger

Status: every #283–#296 requirement has a disposition and its local evidence on
this branch. The changed-genesis candidate completed real SP1 proving, private
native settlement and stored-GRANDPA verification on December 11, 2026 (see
[Immutable candidate qualification](#immutable-candidate-qualification)). One
integration branch, `fix/283-296-integration`, starts from the generic v3
implementation at `cc0300df` (PR #327), on main `f7cbf0b1`. This is not a
deployment, funding or production-audit claim. Historical evidence is retained
without new transactions.

| Number | Requirement | Disposition on this branch |
| --- | --- | --- |
| #283 | Provisional v3 exit ABI/limits bound to the exact spec | Merged earlier. The generic vault/resolver and spec commitment carry it; v3 Forge suite passes |
| #284 | v6 variable-deposit cost schema and cap, provisional values | Merged earlier. Unchanged; the candidate profile keeps the provisional coefficients and is not called calibrated |
| #285 | Rebuild the secondary-holder genesis on the final framework, two reproductions | Done locally for the accepted `cbc24b90…` candidate. Two clean builds agree; `audit-genesis` checks holder, escrow, supply, principal, feature and publisher invariants. The candidate uses immutable exit-package policy 2; that does not imply global capability closure. |
| #286 | Root-specific authority/asset inventory and limits | Merged earlier. Profile module pins and the genesis audit cover the candidate root |
| #287 | Synthetic PV/manifest/envelope Forge harness, reproducible codec, negatives | Imported and adapted (24 tests) against the retained direct-child `NativeAtomicVaultV3`, not the aggregate vault; the codec regenerates both fixture files byte-for-byte. CI compares the bytes and runs the Forge suites |
| #288 | Real guest issuance and 906-byte public values without a prebound instance | Superseded by `proofs/general-move-v3`: deposit issuance runs in the guest, the instance comes from bind, and native/RV64 bytes match. Real proof of the candidate is the qualification below |
| #289 | Acyclic deployment/instance design | Merged earlier; implemented by the bind-only path |
| #290 | One-time proof-bound bind, closed pre-bind intake, rollback/replay, native/guest/real proof | Implemented, with the representation, authority, version/count, activation, finality boundary, ED and identity-graph decisions recorded in [the initialization design](../design/v3-noncircular-instance-initialization.md#implemented-decisions-290). Move tests (rebind, pre-bind consume, ordering), executor bind checks, L1 rollback/competing-bind tests, native/RV64 parity, the candidate's real bind Groth16 regression vector and real private qualification below |
| #291 | Wallet admission conflict resolution | Closed by #246; wallet tests rerun on the final candidate |
| #292 | Research overlay off canonical paths; four-fixture parity; missing input fails | Done. Canonical preparer, manifests and locks unchanged; fresh research and baseline ELFs match on all four fixtures; eight host differentials pass; missing fixture fails |
| #293 | Account for every queued PR without importing unsafe defaults | Every PR #293 left open has a disposition below. #324, #327 and #328 opened later and are outside its queue |
| #294 | Aptos owner withdrawal differs from L1 redemption | Merged earlier; documentation preserved |
| #295 | Implement #292 on current source | Included with updates: the differential test, evidence JSON and VM patch match #295 at `b7838b54`; the research preparer, build script and design note were updated on main, which also includes `test_prepare.py` |
| #296 | Preserve historical verifier measurements | Merged earlier; report preserved, overlay not activated |

The new fixture is synthetic and uses a mock verifier. It is distinct from
real SP1 fixtures, native chain receipts and independently authenticated finality
in [the #326 report](recursive-aggregation-326-local.md). No new public funding,
contract deployment, PR merge or proof-key update is part of this consolidation.

## #293 queue dispositions

At the time of #328, #293 referenced 66 numbers: 23 merged PRs, 18 PRs closed
without merge, one closed issue, 22 open PRs and two open issues (#290 and
#292). The table covers those 22 PRs and #295, which opened after #293.
None of their heads was an ancestor of the #328 integration tip. That is **not**
true of main after #324: it contains the heads of #222 (`89ab4db6`, via
`9ba55070`) and #272 (`a18f7c59`), as well as #210's first commit (`21d9b730`).
The remaining drafts were closed without deleting branches. [#329](https://github.com/junhoyeo/ranvier/issues/329)
records the subsequent file-by-file comparison with main at `1fe2b523` and
distinguishes active follow-ups from historical or deprecated work.

| PR | Disposition |
| --- | --- |
| #210 | Historical strict-zero builder isolated by #318. The [standalone module diagnostic](../../tools/genesis-module-audit/README.md) now uses the current patched graph; its report is not a module or authority certificate. `audit-genesis` separately checks candidate state and authority inventory (#301, #329) |
| #222 | Exit-recipient module is byte-identical in the v3 recipe and now immutable (policy 2); isolated Move checks landed in #322; registration semantics remain #323. The no-derivable-authenticator host patch is byte-identical |
| #224, #236 | Publish-candidate binding. The generic path executes signed user publication with cold verification and the `check_user_output` reserved-address guard from #223; a verifier-identity publication receipt is the open successor #310 |
| #235, #237, #238, #248, #252, #257 | Historical measurements remain archived by #311, #319 and #321. The [isolated fixture exporters](../../tools/amm-fixtures/README.md) and [24-transaction observer](../../tools/amm-independent-observation/README.md) reproduce and check local lab data. They do not enable a retired guest, prove a batch or authenticate chain state; guest and supervision reuse remain #312 and #320 |
| #251, #260 | Parked proving-work drafts ("do not merge"). Witness-size calibration remains #309; provisional coefficients are unchanged here |
| #253, #254, #266 | Reserved-publisher diagnostics on #236. #317 applies #223's `check_user_output` to a real, ordinary publication output with the publisher added to `additional_reserved`. It does not publish from a framework address or `0xa11ce` |
| #272 | Superseded by the aggregate v3 vault on this branch (`AggregateAdmissionV3`, `AggregateNativeJmtVaultV3`), which adds bind-only initialization and closed pre-bind intake; real native settlement is recorded below |
| #276 | Escrow, governance-hardening and publisher patches are byte-identical in the v3 recipe; the secondary patch is the reviewed variant. Four #276 holder-store Move tests absent from that variant run against the final framework through `tools/v3-integration-move-tests` (the `transaction_fee` filter selects 16 tests, all passing: 13 in `0x1::transaction_fee` and 3 `stake` fee tests), next to the executor's untransferable, frozen, non-concurrent holder reader |
| #277 | Measurement kept; default activation removed (#292/#295) |
| #281 | Superseded by `v3_withdrawals`, `v3_accounting` and `v3_fees`, which authenticate the boundary from actual VM outputs and state |
| #285 | Its zero-bootstrap patch is byte-identical in the current recipe. `audit-genesis` checks the freshly built current state, not the historical #285 parent. This is the local readback portion of #316, not its production authority gate; see the [snapshot and reader map](v3-escrow-genesis-diagnostic-history.md#current-secondary-holder-candidate-316). |
| #287 | Imported (see table above) |
| #288 | Superseded by `proofs/general-move-v3` (see table above) |
| #295 | Included (see table above) |

## Local checks on `57fa2b3f`

Hosted Actions did not run (billing). These are local runs on the exact commit:

- Rust workspace: 264 passed, 0 failed, 1 ignored.
- `contracts/v3-settlement` Forge: 61 passed, no skips, including the 24
  synthetic `GuestPvFixtureV3Test` cases and the #290 bind rollback test (mock
  verifier plumbing).
- Real recursive Groth16 vectors in `RecursiveGroth16LocalTest`: 2 passed (the
  historical #326 proofs). The candidate's real bind and two-child vectors added
  afterwards bring this to 4.
- `tools/generate_v3_aggregate_vectors.py --check` and the Rust codec
  regenerate the committed fixture bytes exactly.
- Research isolation guards: 5 passed. Python: 195 passed, 12 skipped
  (`bittensor` not installed).
- Move: `move` 27, `defi-local` 5, `ethereum-typed-actions` 4; v3 integration
  Move tests `tao_deposit` 8, `tao_withdraw` 8, `transaction_fee` 16 (13 in
  `0x1::transaction_fee` and 3 `stake` fee tests matched by the filter).
- Wallet typed-action vectors (#291) pass, and `git diff --check` is clean.
- Standalone executor suite: 143 passed, 0 failed, 10 ignored at `434df5cb` and
  again at `78558d7f`. After `434df5cb` no executor or patch source changed; the
  generic guest's embedded profile (`profile.bcs`) and the aggregator child pin
  changed in `285e6527`.
- Canonical payment preparer, batch manifest/lock and generic guest entrypoint
  remain byte-identical to the inherited source. The aggregator child identity
  (`proofs/settlement-aggregator/child_identity.rs`) changed in `285e6527` to
  the candidate child ELF `4664d52f…` and verifying key `0x771db3e2…`.

These checks do not replace the candidate's real proof and settlement
qualification below.

## Review follow-up

A nine-reviewer pass over `98487df6` found no production-code defect. Its
test, CI and wording findings are fixed here without changing any contract,
Move, guest or profile source, so the qualified candidate is unchanged:

- `contracts/v3-settlement` Forge: 66 passed (61 plus five new tests). One new
  test reaches the bind-only `inputCount/keptCount == 1` and zero-boundary
  rules with composer-valid children; before it, deleting either rule left all
  61 tests passing. Four new tests cover the aggregate vault's `claimOutbox`
  and `refundUnconsumed`: per-height outboxes, replay by position and by
  intent, transfer rollback, withdrawal/refund caps, refunds only after escape
  and the ED-reserve floor. Deleting the `spentIntent` check or the ED floor
  check now fails a test. All use mock verifier and mock precompiles.
- `tools/v3-integration-move-tests/run.py` requires exactly 8, 8 and 16 tests
  for its filters and now also runs the exit-recipient package's 5 tests.
- `tools/v3-integration-native/check_build.py` prepares the gitignored genesis
  host and VM overlay with the existing digest-checked preparers and compiles
  `genesis` and `audit-genesis`; it passed from a clean export of `98487df6`.
- CI gains a Forge job (Foundry v1.5.1, solc 0.8.30 checked by SHA-256) and
  runs the compile gate in the native job. Hosted Actions still have not run.
- Stale lines in `move-profiles/taocoin-v3-integration/sources/tao_withdraw.move`
  stay: package metadata embeds the source, so editing a comment would change
  the qualified genesis root. The profile README records this.

## Discovered integration defects

- The original research RV64 graph lacked the current executor's v3 cache
  constructors. A private paired block-executor/environment selection now
  resolves that interface; canonical overlay bytes are unchanged. Fresh build
  and runtime parity on all four fixtures (#292 above) passed with it.
- Two clean generic-v3 reconstructions reproduced the historical root and all
  four genesis artifacts, but the new #285 readback discovered that the exit
  recipient package metadata was compatibility policy 1, despite its README
  claiming immutable. The immutable policy is now explicit in Move.toml, and the
  change from policy 1 to policy 2 produced a new candidate genesis identity.
  For that candidate the [genesis builder and state auditor](../../tools/v3-integration-native/README.md#package-policies-for-this-candidate)
  pin the six framework packages to their existing compatible policy (1) and
  the exit-recipient package to immutable (2). The packages do not all share
  one publisher, and a policy number alone says nothing about who can sign an
  upgrade. These host checks do not change the genesis bytes.
  Existing #326 proofs remain historical evidence for their original root/key;
  they are not relabeled as proofs of this candidate. The candidate's own
  profile, guest, key and proofs are qualified below.


## Immutable candidate execution

Candidate root `cbc24b9062540a17021e7d186acdf86ef3197b8669f950b57294f9022eb474e9`
and profile SHA3 `d924ba56bca502f1a5b9e7c17489e09ba8358a340389303ba787c3b006dd82f8`
reproduce across two clean builds. Native full-state and authenticated sparse
execution agree for bind and two mixed chunks. The new RV64 ELF SHA-256 is
`4664d52f6e4c81a5ba5904cdfb6baa5fdc0f19a351fd79eba6a950628f38f6ef`;
all three runs match their native 906 bytes, including publish/call, kept abort,
refund and nested withdrawal. Rebinding rejects. The source pin now selects
this execution-qualified candidate. Old proof fixtures remain separate
regression vectors for their original program key.

## Immutable candidate qualification

A fresh isolated spec-498 chain (chain ID 42, genesis
`0x3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650`) ran the
candidate from bind to payout on December 10–11, 2026. The historical #205 and
#326 chains, proofs and processes were not used. The pinned inputs were the
generic child ELF `4664d52f…f38f6ef`, the aggregator ELF `90bee2e6…341d6830`
and aggregate key
`0x00e353a860f22c2460a384a917cbd48d291773483b33d84ec248d8ea2437e028`. The
contracts deployed for this run were:

- vault `0x3ed62137c5db927cb137c26455969116bf0c23cb`, artifact SHA-256
  `1e0aeca2…`, the same artifact as #326
- verifier `0xc01ee7f10ea4af4673cfff62710e1d7792aba8f3`
- composer `0x970951a12f975e6762482aca81e57d5a2a4e73f4`
- inbox `0x875d8514cbe4b2fe46af875e5db100cc7cf63961`
- instance `0xca99143f9b8dd9fedf19c146a9c29c36fcaf175b0a0ed8baf802d108b58e6d09`

One machine ran the whole workflow on CPU. Every proof stage recorded that its
pinned inputs were unchanged.

### Real SP1 proofs

| Proof | Wall time | Peak RSS / footprint | Public values SHA-256 |
| --- | --- | --- | --- |
| Bind compressed child | 3,299.9 s | 26.5 / 41.9 GB | `d78c60f7…` |
| Bind aggregate Groth16 (1 child) | 744.8 s | 26.6 / 30.9 GB | `8c8d67ee…` (1041 bytes) |
| First application compressed child | 11,309.2 s | 31.4 / 45.0 GB | `0ed0548f…` |
| Second application compressed child | 11,380.2 s | 33.0 / 45.0 GB | `fe169ef2…` |
| Two-child aggregate Groth16 | 764.8 s | 29.0 / 31.1 GB | `d7e523fa…` (1041 bytes) |

Each child's public values equal its native capture, and the RV64 execute-only
run produced the same 906 bytes before proving. The aggregates bind child
public values in order. In `contracts/tao-proof`, the stock v6.1.0 verifier
accepts both aggregate proofs. It rejects a changed public byte, proof byte or
key, the historical #326 key, and the bind proof offered for the settlement
statement (`RecursiveGroth16LocalTest`, 4 passed).

### Native chain receipts and controls (RPC observations)

| Step | Block | Transaction | Gas |
| --- | --- | --- | --- |
| Bind aggregate submit | 509 | `0x9fc6b9efe902d67dc40351b58210e055543e00532b4b7f81afe04641cbef5968` | 581,513 |
| Deposit, 1,000,000,000 rao | 510 | `0x03efe95e4c41d12299e6565e42c6537d5a2a5d1251014dea7d8f58b9ee84fd69` | |
| Two-child aggregate submit (anchor 512) | 2471 | `0xffbe2de7a6540751c8933c07367153d30cd207a169eb6b87771ba8d6ad4b70f9` | 782,181 |
| Claim, 40,000 rao | 2472 | `0x23ade179c222fa145ebe9b2254fc1a0f65efa58c452ffba445ab6ee231fb24b0` | 138,326 |

On-chain verifier calls accepted each valid aggregate and rejected a changed
public value or proof. Before each submission, simulated vault calls rejected a
mutated proof, a mutated envelope, a duplicated child and a missing child, and
for the two-child aggregate also reversed children. After acceptance an
identical resubmission was rejected, and after the claim a replayed claim was
rejected. Each transaction was sent once from a recorded journal.

### Stored-GRANDPA-authenticated finality

The stored GRANDPA justification at block **2560**, hash
`0xcb8a2bfdd9d35aa52b58887b71a2910122f885ce5ed45d43677b80c88d9d2728`, covers
the claim. Offline verifiers use it to authenticate several pieces of evidence:

- the bind, deposit and two-child aggregate Frontier receipts, with their
  parent and post state roots, signed transaction bytes and expected events
- the claim receipt, its `OutboxPaid` event and both spent nullifiers
- beneficiary balance `1,000,000,000,000,000 → 1,000,000,000,040,000` rao
- vault balance `1,000,000,500 → 999,960,500` rao, which equals deposited
  principal 1,000,000,000 minus 40,000 paid plus the 500-rao ED reserve
- a paid-withdrawal counter of 40,000, with the other paid counters at zero

All four verifications were rerun from the retained inputs into fresh output
directories, and the outputs were identical. As in #326, the GRANDPA verifier
supports only the pinned development genesis authority set. This authenticates
one local chain's history; it is not trust in a production authority set.

Evidence root (local, not portable):
`/Volumes/Extreme SSD/ranvier-build/issues-283-296/qual`.
