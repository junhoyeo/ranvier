<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Issues and PRs #283–#296: integration ledger

Status: in progress. One integration branch, `fix/283-296-integration`, starts
from the already-verified generic v3 implementation at `cc0300df` (PR #327),
on main `f7cbf0b1`. This document records requirements, not a blanket completion
or deployment claim. Historical evidence is retained without new transactions.

| Number | Requirement / disposition | Integration state |
| --- | --- | --- |
| #283 | Preserve provisional v3 exit ABI/limits and exact spec binding | Already merged; current contract/executor gates to recheck |
| #284 | Preserve v6 variable-deposit cost schema and cap; do not call provisional values calibrated | Already merged; exact-candidate policy gates pending |
| #285 | Rebuild secondary-holder genesis against selected final framework and verify two independent reproductions | Current generic v3 recipe selected; fresh compile/reproduction in progress |
| #286 | Retain root-specific authority/asset inventory and its limitations | Already merged; generic profile inventory independently retained |
| #287 | Strict synthetic PV/manifest/envelope bindings, reproducible codec fixture, negative cases | Imported and adapted to maxTxBytes queue field; 24 focused / 60 full v3 Forge tests passed on working tree |
| #288 | Actual guest issuance/public-value integration without prebound instance or unsupported escrow claims | New generic serial guest from #327 supplies the implemented path; source/proof/evidence rechecks pending |
| #289 | Acyclic deployment/instance design | Already merged; concrete bind implementation included from #327 |
| #290 | One-time proof-bound bind, closed intake before bind, rollback/replay guards, native/guest/real-proof qualification | Implementation and real private evidence included; exact-candidate offline reruns pending |
| #291 | Wallet/legacy admission conflict resolution and pinned validation | Already resolved on main via #246; combined-candidate checks pending |
| #292 | Keep native prologue/epilogue experiment off canonical paths; four fixture parity and missing-input controls | Six isolated files imported from #277+#295 composite; canonical preparer/manifests/locks unchanged; fresh gates pending |
| #293 | Account for all queue entries and qualification dependencies without importing unsafe/obsolete default behavior | Original 66 referenced numbers inventoried; current dispositions and missing gates in review |
| #294 | Aptos owner withdrawal differs from L1 redemption | Already merged; preserve documentation |
| #295 | Implement #292 isolation on actual current source/graph | Included with #292; current-main build/parity evidence to refresh |
| #296 | Preserve historical verifier measurements without activating old overlay | Already merged; retained report preserved |

The new fixture is synthetic and uses a mock verifier. It is distinct from
real SP1 fixtures, native chain receipts and independently authenticated finality
in [the #326 report](recursive-aggregation-326-local.md). No new public funding,
contract deployment, PR merge or proof-key update is part of this consolidation.

## Working-tree checks so far

- Rust workspace tests completed successfully on the external SSD target.
- `GuestPvFixtureV3Test`: 24 passed, no skips.
- Full `contracts/v3-settlement`: 60 passed, no skips (mock/native-mapping test plumbing).
- Rust codec regenerated both committed fixture artifacts byte-for-byte.
- Canonical payment preparer, batch manifest/lock, generic guest entrypoint and
  aggregator child identity remain byte-identical to the inherited source.

These checks will be rerun or bound to the final published candidate. They do
not replace pending host/Move/RV64/evidence qualification listed above.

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
