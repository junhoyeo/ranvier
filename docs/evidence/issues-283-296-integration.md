<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Issues and PRs #283–#296: integration ledger

Status: in progress. One integration branch, `fix/283-296-integration`, starts
from the already-verified generic v3 implementation at `cc0300df` (PR #327),
on main `f7cbf0b1`. This document records requirements, not a blanket completion
or deployment claim. Historical evidence is retained without new transactions.

| Number | Requirement | Disposition on this branch |
| --- | --- | --- |
| #283 | Provisional v3 exit ABI/limits bound to the exact spec | Merged earlier. The generic vault/resolver and spec commitment carry it; v3 Forge suite passes |
| #284 | v6 variable-deposit cost schema and cap, provisional values | Merged earlier. Unchanged; the candidate profile keeps the provisional coefficients and is not called calibrated |
| #285 | Rebuild the secondary-holder genesis on the final framework, two reproductions | Done on the final #326 recipe. Two clean builds agree; `audit-genesis` rechecks the #285 holder, escrow, supply, principal, feature and publisher invariants and found the mutable exit package, now fixed (policy 2) |
| #286 | Root-specific authority/asset inventory and limits | Merged earlier. Profile module pins and the genesis audit cover the candidate root |
| #287 | Synthetic PV/manifest/envelope Forge harness, reproducible codec, negatives | Imported and adapted (24 tests); the codec regenerates both fixture files byte-for-byte; CI compares them |
| #288 | Real guest issuance and 906-byte public values without a prebound instance | Superseded by `proofs/general-move-v3`: deposit issuance runs in the guest, the instance comes from bind, and native/RV64 bytes match. Real proof of the candidate is the qualification below |
| #289 | Acyclic deployment/instance design | Merged earlier; implemented by the bind-only path |
| #290 | One-time proof-bound bind, closed pre-bind intake, rollback/replay, native/guest/real proof | Implemented, with the representation, authority, version/count, activation, finality boundary, ED and identity-graph decisions recorded in [the initialization design](../design/v3-noncircular-instance-initialization.md#implemented-decisions-290). Move tests (rebind, pre-bind consume, ordering), executor bind checks, L1 rollback/competing-bind tests, native/RV64 parity, the candidate's real bind Groth16 regression vector and real private qualification below |
| #291 | Wallet admission conflict resolution | Closed by #246; wallet tests rerun on the final candidate |
| #292 | Research overlay off canonical paths; four-fixture parity; missing input fails | Done. Canonical preparer, manifests and locks unchanged; fresh research and baseline ELFs match on all four fixtures; eight host differentials pass; missing fixture fails |
| #293 | Account for every queued PR without importing unsafe defaults | Every PR #293 left open has a disposition below. #324, #327 and #328 opened later and are outside its queue |
| #294 | Aptos owner withdrawal differs from L1 redemption | Merged earlier; documentation preserved |
| #295 | Implement #292 on current source | Included; the six research files are byte-identical to the stage used for the #292 results |
| #296 | Preserve historical verifier measurements | Merged earlier; report preserved, overlay not activated |

The new fixture is synthetic and uses a mock verifier. It is distinct from
real SP1 fixtures, native chain receipts and independently authenticated finality
in [the #326 report](recursive-aggregation-326-local.md). No new public funding,
contract deployment, PR merge or proof-key update is part of this consolidation.

## #293 queue dispositions

#293 referenced 66 numbers: 23 PRs merged, 18 PRs closed without merge, 1
closed issue, 22 open PRs and 2 open issues (#290, #292). The table below covers
those 22 open PRs plus #295, which is in this branch's #283–#296 range but was
opened after #293. They were compared file by file against this branch (heads
fetched as read-only refs). None is an ancestor
of this branch, and none is merged wholesale: each carries stale executor, VM or
guest ancestry that the generic v3 path replaced. Their branches stay open and
unchanged; a closing decision belongs to the owner.

| PR | Disposition |
| --- | --- |
| #210 | Historical strict-zero builder isolated by #318. Its standalone audit lock remains #301; the current genesis audit is `audit-genesis` |
| #222 | Exit-recipient module is byte-identical in the v3 recipe and now immutable (policy 2); isolated Move checks landed in #322; registration semantics remain #323. The no-derivable-authenticator host patch is byte-identical |
| #224, #236 | Publish-candidate binding. The generic path executes signed user publication with cold verification and the reserved-address output guard (#317); a verifier-identity publication receipt is the open successor #310 |
| #235, #237, #238, #248, #252, #257 | AMM lab fixtures on the retired diagnostic batch path. Historical results archived by #311, #319 and #321; reuse is tracked by #312 and #320. The generic program executes publish-then-call without a lab adapter |
| #251, #260 | Parked proving-work drafts ("do not merge"). Witness-size calibration remains #309; provisional coefficients are unchanged here |
| #253, #254, #266 | Reserved-publisher diagnostics on #236. The reserved-module guard is applied in `check_user_output` and tested on a real output by #317 |
| #272 | Superseded by the aggregate v3 vault on this branch (`AggregateAdmissionV3`, `AggregateNativeJmtVaultV3`), which adds bind-only initialization and closed pre-bind intake; real native settlement is recorded below |
| #276 | Escrow, governance-hardening and publisher patches are byte-identical in the v3 recipe; the secondary patch is the reviewed variant. Four #276 holder-store Move tests absent from that variant run against the final framework through `tools/v3-integration-move-tests` (16/16 `transaction_fee` tests pass), next to the executor's untransferable, frozen, non-concurrent holder reader |
| #277 | Measurement kept; default activation removed (#292/#295) |
| #281 | Superseded by `v3_withdrawals`, `v3_accounting` and `v3_fees`, which authenticate the boundary from actual VM outputs and state |
| #285 | Its zero-bootstrap patch is byte-identical in the recipe; its genesis checks are re-run against the final framework by `audit-genesis` (#316's requirement) |
| #287 | Imported (see table above) |
| #288 | Superseded by `proofs/general-move-v3` (see table above) |
| #295 | Included (see table above) |

## Local checks on `57fa2b3f`

Hosted Actions did not run (billing). These are local runs on the exact commit:

- Rust workspace: 264 passed, 0 failed.
- `contracts/v3-settlement` Forge: 61 passed, no skips, including the 24
  synthetic `GuestPvFixtureV3Test` cases and the #290 bind rollback test (mock
  verifier plumbing).
- Real recursive Groth16 vectors in `RecursiveGroth16LocalTest`: 2 passed (the
  historical #326 proofs). The candidate's real bind vector added afterwards
  brings this to 3.
- `tools/generate_v3_aggregate_vectors.py --check` and the Rust codec
  regenerate the committed fixture bytes exactly.
- Research isolation guards: 5 passed. Python: 195 passed, 12 skipped
  (`bittensor` not installed).
- Move: `move` 27, `defi-local` 5, `ethereum-typed-actions` 4; v3 integration
  Move tests `tao_deposit` 8, `tao_withdraw` 8, `transaction_fee` 16.
- Wallet typed-action vectors (#291) pass, and `git diff --check` is clean.
- Standalone executor suite at `434df5cb`: 143 passed, 0 failed, 10 ignored. No
  executor, patch or guest source changed after that commit; it is rerun on
  the final head.
- Canonical payment preparer, batch manifest/lock, generic guest entrypoint and
  aggregator child identity remain byte-identical to the inherited source.

These checks do not replace the candidate's real proof and settlement
qualification below.

## Discovered integration defects

- The original research RV64 graph lacked the current executor's v3 cache
  constructors. A private paired block-executor/environment selection now
  resolves that interface; canonical overlay bytes are unchanged. Fresh build
  and runtime parity remain the acceptance gate.
- Two clean generic-v3 reconstructions reproduced the historical root and all
  four genesis artifacts, but the new #285 readback discovered that the exit
  recipient package metadata was compatibility policy 1, despite its README
  claiming immutable. The immutable policy is now explicit in Move.toml and
  the genesis builder rejects policy 1. This changes candidate genesis identity.
  Existing #326 proofs remain historical evidence for their original root/key;
  they are not relabeled as proofs of this candidate. New profile/guest/key and
  proof qualification is required before declaring the new candidate complete.


## Immutable candidate execution

Candidate root `cbc24b9062540a17021e7d186acdf86ef3197b8669f950b57294f9022eb474e9`
and profile SHA3 `d924ba56bca502f1a5b9e7c17489e09ba8358a340389303ba787c3b006dd82f8`
reproduce across two clean builds. Native full-state and authenticated sparse
execution agree for bind and two mixed chunks. The new RV64 ELF SHA-256 is
`4664d52f6e4c81a5ba5904cdfb6baa5fdc0f19a351fd79eba6a950628f38f6ef`;
all three runs match their native 906 bytes, including publish/call, kept abort,
refund and nested withdrawal. Rebinding rejects. The source pin now selects
this execution-qualified candidate; actual compressed/aggregate proof and
private settlement qualification remain pending. Old proof fixtures remain
separate regression vectors for their original program key.
