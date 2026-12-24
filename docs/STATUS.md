# Implementation and work-in-progress status

## Later private-chain settlements

These are three separate qualification runs. Each ran on a private chain and checked the payout against a stored GRANDPA justification. Block heights are local to each chain.

| Run | Accepted transition and payout | Claim block | Justification block |
| --- | --- | ---: | ---: |
| [#205, v2](evidence/private-native-settlement-qualification.md) | Issuance and payment/withdrawal heads; 40,000 test rao paid to the diagnostic beneficiary | 4,241 | 4,608 |
| [#326, recursive v3](evidence/recursive-aggregation-326-local.md) | Bind and two-child application aggregate; 40,000 test rao paid | 2,722 | 3,072 |
| [#283–#296, changed-genesis recursive v3 candidate](evidence/issues-283-296-integration.md#immutable-candidate-qualification) | Fresh chain, separately pinned guest and aggregate key; bind, settlement and a payout of 40,000 test rao | 2,472 | 2,560 |

The runs do not establish public-chain settlement, an externally audited genesis or verifier, a reproducible build of the qualified guest, or authority to deploy or handle funds. They do not pay a claim on any other chain. [#31](https://github.com/junhoyeo/ranvier/issues/31) tracks settlement binding; [#316](https://github.com/junhoyeo/ranvier/issues/316) and [#329](https://github.com/junhoyeo/ranvier/issues/329) record remaining genesis and release decisions.

## December 6 historical snapshot

The rest of this document describes December 6, 2026, at main `6af5a0a`. Measurements and PR states below refer to that snapshot and their pinned fixtures; later changes may supersede them. At that snapshot, every PR linked below had merged into main unless marked as an open draft. Merging did not qualify any of this work: the guest crates remain labelled source-only and not proof eligible, and nothing is deployed or funded.

After that snapshot, main `0fdcb30` includes [#271](https://github.com/junhoyeo/ranvier/pull/271), a local verifier optimization, and [#270](https://github.com/junhoyeo/ranvier/pull/270), a v3 transition codec, not an integrated v3 settlement. Their inclusion does not qualify the guest or establish settlement.

For what the system is and how the parts connect, see the [README](../README.md) and [architecture](ARCHITECTURE.md).

## Settlement guest cost

[PR #188](https://github.com/junhoyeo/ranvier/pull/188) (merged December 5) profiles one pinned chain184 payment capture on SP1 RV64. Each step exited successfully and produced the same 873 public bytes. These are execution steps, not proof times.

| Change | RV64 steps |
| --- | ---: |
| Rebuilt baseline | 734,168,747 |
| Direct authenticated reads | 226,971,853 |
| Verified-module cache warm-up | 102,191,519 |
| SP1 Keccak precompile | 73,205,790 |
| Bump allocator | 55,338,863 |
| SP1 Ed25519 path | 47,664,843 |
| Aligned RV64 memcmp | 44,428,338 |
| Unrolled misaligned memcmp | 42,836,602 |
| Aligned tiny-keccak XOR | 41,794,750 |
| Bulk SP1 witness hash decoding | 39,195,660 |
| Reuse checked payment signatures | 38,799,993 |
| Memoize metadata by live module owner | 38,596,533 |

At #188 tip `1d71844`, the last result is 5.26% of the rebuilt baseline for this capture, a 19.02x baseline-to-result ratio. It measured 45,444,218 local SP1 proving gas units (PGU). PGU is not proof time or prover cost. The Ed25519 gate compared 1,689 cases; finite tests do not prove equivalence for all inputs. The first four rows of the table are recorded only in the #188 description; the later rows also appear in the [guest README](../proofs/chain184-settlement-draft/README.md).

The #188 measurements were taken with machine-local dependency patches. [#204](https://github.com/junhoyeo/ranvier/pull/204) now reconstructs the guest overlays from pinned sources with the [#163](https://github.com/junhoyeo/ranvier/pull/163) preparer, and the guest manifest no longer names machine-local paths. The rebuilt ELF is not byte-identical to the measured one. On the same capture, a fixed-path rebuild returned the same 873 public bytes at 38,583,142 steps, and the #204 description records 38,513,169 steps at its final commit `dfb99f8`. The cause of the step differences is not established. The existing proof does not authenticate the rebuilt ELF. Cold-target and cross-machine rebuilds remain open in [issue #197](https://github.com/junhoyeo/ranvier/issues/197); see the [reconstruction evidence](../proofs/chain184-settlement-draft/reproducibility-evidence.md).

The "verified-module cache warm-up" row skips bytecode verification for modules authenticated by the parent root. Root authentication proves the bytes, not that they were verified. [#212](https://github.com/junhoyeo/ranvier/pull/212) replaced #188's process-global module pins with a config-bound scope that lasts one execution, and the ordinary executor path is cold. A publication guest built at `40b48b3` on that branch produced the same 873 public bytes at 38,814,369 steps and 45,671,246 PGU ([diagnostic](../proofs/chain184-settlement-draft/VERIFY-ONCE-DIAGNOSTIC.md)). No audited genesis establishes the assumption; see [VERIFY-ONCE](design/VERIFY-ONCE.md).

[PR #209](https://github.com/junhoyeo/ranvier/pull/209) records a local CPU Groth16 proof for the exact `1d71844` payment ELF ([evidence](evidence/payment-groth16-1d71844.md)). The Solidity proof is 356 bytes; the complete supervisor took 3,311.330 seconds. SP1 SDK verification and the stock v6.1 Solidity verifier accepted it, with altered-proof and altered-public-value rejection controls. The publication and predecessor are synthetic. The guest logged an insecure RNG warning, which needs further audit. This is not L1 acceptance or a qualified production key.

[PR #206](https://github.com/junhoyeo/ranvier/pull/206) pins the settlement contract to a spec-498 port of the v6.1 verifier, which calls the curve-addition precompile at `0x09` instead of `0x06`, and rejects the stock v6.1 runtime. On a private, network-isolated, manual-seal spec-498 chain, that port accepted the same proof in one transaction using 255,117 gas, and transactions with altered public values and an altered proof failed ([record](../contracts/tao-proof/qualification/PAIRED-HISTORY.md), [report](../contracts/tao-proof/qualification/evidence/positive-v61-498.json)). This is a verifier-only run with the synthetic payment context. The chain report does not establish the ELF-to-key mapping. It is not a publication-bound settlement, a payout or finality.

[PR #187](https://github.com/junhoyeo/ranvier/pull/187) (merged December 5) proposes confirmed and finalized tiers and measures a batch guest. These results use #188 base `1d71844` and batch commit `dc51737`; the full series is in [BATCHED-SETTLEMENT](design/BATCHED-SETTLEMENT.md).

| Batch | RV64 steps | Local SP1 PGU |
| --- | ---: | ---: |
| 1 payment | 33,443,404 | 40,087,490 |
| 1 payment + withdrawal | 38,946,584 | 45,416,236 |
| 10 payments + withdrawal | 82,543,390 | 86,998,315 |
| 100 payments | 531,749,589 | 517,578,724 |

The 100-payment fixture includes one kept abort. It averages 5.32 million steps and 5.18 million PGU per payment. The steps per payment are about 69 times lower than the 366,943,213 steps per payment of the historical two-payment reference window; the fixtures and guest revisions differ. A two-point fit using the 1- and 100-payment runs gives approximately 28.4 million fixed steps plus 5.03 million per payment. Witnesses contained 59 rows / 186,874 bytes at N=1 and 157 rows / 267,555 bytes at N=100.

Host sparse replays matched full-state transaction outputs and post roots at all four sizes. The guest's committed post roots, output digests, outbox counts and roots also matched. Payment-only public bytes matched the prior guest; withdrawal public bytes changed in the corrected outbox root. The prototype rejects two withdrawals. This measurement format is not the publication-v2 format. The host tests passed at `dc51737`; five external-fixture tests remained ignored. Historical withdrawal roots used the transaction ordinal instead of the outbox position and are not valid claim roots. No batch proof or prover memory was measured.

## DeFi proposals

The [umbrella issue #192](https://github.com/junhoyeo/ranvier/issues/192) tracks these changes. All four PRs merged on December 5 (UTC) and all four tracking issues remain open. The code requires review and is not production-ready.

| Track | PR | Current scope and limits |
| --- | --- | --- |
| AMM [#189](https://github.com/junhoyeo/ranvier/issues/189) | [#193](https://github.com/junhoyeo/ranvier/pull/193) | Concentrated liquidity, a router, and pool custody in [`move-packages/ranvier-clmm`](../move-packages/ranvier-clmm/README.md); 393 Move tests on main. Further security review, deployment and proof-cost qualification remain. |
| Lending [#190](https://github.com/junhoyeo/ranvier/issues/190) | [#195](https://github.com/junhoyeo/ranvier/pull/195) | Local lending port and package-publishing work. See the PR for its integration and review limits. |
| Ethereum wallet [#191](https://github.com/junhoyeo/ranvier/issues/191) | [#198](https://github.com/junhoyeo/ranvier/pull/198) | Typed-action authentication prototype. Its wrapper and chain-specific execution remain incomplete. |
| Shared prerequisites | [#194](https://github.com/junhoyeo/ranvier/pull/194) | Local assets, oracle interface, and package-publishing probe. |

### DeFi scratch measurements

[PR #208](https://github.com/junhoyeo/ranvier/pull/208) is still an open draft, so its evidence files are not on main. It reports local CLMM diagnostic executions. These warm runs assume verified genesis and publication history and matching verifier configuration; they do not prove those assumptions. The scratch guest accepts caller-supplied roots, omits settlement admission and rejects module writes only after execution. This is unsound for production. Each action has a separate parent, not a proven lifecycle.

| CLMM action | Warm RV64 steps | Warm SP1 PGU |
| --- | ---: | ---: |
| Pool create | 36,590,059 | 42,347,240 |
| Position open + mint | 37,394,057 | 44,336,793 |
| Burn | 29,985,009 | 35,957,456 |
| Collect | 31,129,984 | 37,550,997 |
| Swap, 0 changed initialized tick rows | 39,254,029 | 44,377,775 |
| Swap, 1 changed initialized tick row | 43,911,772 | 48,752,629 |
| Swap, 2 changed initialized tick rows | 46,864,704 | 51,030,770 |

These are mock executions, not proofs or prover costs. The runs emitted an insecure RNG warning, and source-to-bytecode reproducibility remains open. See #208 for cold measurements and the distinct Aave and no-op wallet experiments.

## License

First-party code is licensed under AGPL-3.0-or-later after [#202](https://github.com/junhoyeo/ranvier/pull/202). Third-party code retains its own licenses and notices. See [LICENSE](../LICENSE) and [third-party notices](../THIRD_PARTY_NOTICES.md).

## Verification and open settlement work

Hosted GitHub Actions jobs were blocked by an account spending limit from December 4, 2026 until the repository became public on December 23. The last successful hosted run before that was on December 3. Runs in between ended in seconds with the annotation "The job was not started because an Actions budget is preventing further use." PRs merged in that time had no hosted result. Some record local runs of the `verify.yml` steps in their descriptions and some record only partial local checks. For example, [#199](https://github.com/junhoyeo/ranvier/pull/199) records local Move and executor checks before its merge into the feature branch. Local runs do not replace hosted CI.

At this snapshot the settlement contract pinned the chain-adapted verifier (#206), and the local proof had passed it in a verifier-only run. There was no proof bound to a real publication and accepted head, audited genesis, reproducible build of the proved ELF, or funded deployment qualification. The [40,000-rao withdrawal request](https://github.com/junhoyeo/ranvier/pull/147) had not been paid. For the later payouts on separate private chains, see [the qualification records above](#later-private-chain-settlements).

## Other merged work not covered above

These merged on December 5 (UTC). None changes the limits above.

| PR | What it adds | Limit stated in the PR |
| --- | --- | --- |
| [#203](https://github.com/junhoyeo/ranvier/pull/203) | Sparse chain184 replay qualification and source-only settlement guest drafts | Prerequisite for #187 and #188, not proof qualification |
| [#213](https://github.com/junhoyeo/ranvier/pull/213) | Separate legacy and sparse envelope parent-root profiles; the standalone executor's default tests join `verify.yml` | The root constants identify local fixtures, not accepted heads |
| [#177](https://github.com/junhoyeo/ranvier/pull/177) | Offline reconciliation of native fee principal | No active fee policy, coin movement or payout |
| [#169](https://github.com/junhoyeo/ranvier/pull/169), [#175](https://github.com/junhoyeo/ranvier/pull/175) | Signed-transition guest diagnostics | Interpreter runs, not proofs |
