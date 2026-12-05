# Implementation and work-in-progress status

Status as of December 5, 2026. Measurements refer to the linked draft PRs and their pinned fixtures; later changes may supersede them. Draft PRs are not part of main. Follow the linked PRs for scope, evidence, and updates.

## Settlement guest cost

[PR #188](https://github.com/junhoyeo/ranvier/pull/188) profiles one pinned chain184 payment capture on SP1 RV64. Each step exited successfully and produced the same 873 public bytes. These are execution steps, not proof times.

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

At #188 tip `1d71844`, the last result is 5.26% of the rebuilt baseline for this capture, a 19.02x baseline-to-result ratio. It measured 45,444,218 local SP1 proving gas units (PGU). PGU is not proof time or prover cost. The Ed25519 gate compared 1,689 cases; finite tests do not prove equivalence for all inputs. The full payment guest has not been proved. The draft depends on machine-local dependency patches; [issue #197](https://github.com/junhoyeo/ranvier/issues/197) tracks a reproducible preparation path using the work in [#163](https://github.com/junhoyeo/ranvier/pull/163).

[PR #187](https://github.com/junhoyeo/ranvier/pull/187) proposes confirmed and finalized tiers and measures a batch guest. These results use #188 base `1d71844` and batch tip `dc51737`.

| Batch | RV64 steps | Local SP1 PGU |
| --- | ---: | ---: |
| 1 payment | 33,443,404 | 40,087,490 |
| 1 payment + withdrawal | 38,946,584 | 45,416,236 |
| 10 payments + withdrawal | 82,543,390 | 86,998,315 |
| 100 payments | 531,749,589 | 517,578,724 |

The 100-payment fixture includes one kept abort. It averages 5.32 million steps and 5.18 million PGU per payment. The steps per payment are about 69 times lower than the 366,943,213 steps per payment of the historical two-payment reference window; the fixtures and guest revisions differ. A two-point fit using the 1- and 100-payment runs gives approximately 28.4 million fixed steps plus 5.03 million per payment. Witnesses contained 59 rows / 186,874 bytes at N=1 and 157 rows / 267,555 bytes at N=100.

Host sparse replays matched full-state transaction outputs and post roots at all four sizes. The guest's committed post roots, output digests, outbox counts and roots also matched. Payment-only public bytes matched the prior guest; withdrawal public bytes changed in the corrected outbox root. The prototype rejects two withdrawals. This measurement format is not the publication-v2 format. The host tests passed at `dc51737`; five external-fixture tests remained ignored. Historical withdrawal roots used the transaction ordinal instead of the outbox position and are not valid claim roots. No batch proof or prover memory was measured.

## DeFi proposals

The [umbrella issue #192](https://github.com/junhoyeo/ranvier/issues/192) tracks these draft changes. They require review and are not production-ready.

| Track | Draft | Current scope and limits |
| --- | --- | --- |
| AMM [#189](https://github.com/junhoyeo/ranvier/issues/189) | [#193](https://github.com/junhoyeo/ranvier/pull/193) | Concentrated liquidity, a router, and pool custody; 220 Move tests. Stacked on #194. Further security review, deployment and proof-cost qualification remain. |
| Lending [#190](https://github.com/junhoyeo/ranvier/issues/190) | [#195](https://github.com/junhoyeo/ranvier/pull/195) | Local lending port and package-publishing work. See the PR for its integration and review limits. |
| Ethereum wallet [#191](https://github.com/junhoyeo/ranvier/issues/191) | [#198](https://github.com/junhoyeo/ranvier/pull/198) | Typed-action authentication prototype. Its wrapper and chain-specific execution remain incomplete. |
| Shared prerequisites | [#194](https://github.com/junhoyeo/ranvier/pull/194) | Local assets, oracle interface, and package-publishing probe. |

## License

First-party code is licensed under AGPL-3.0-or-later after [#202](https://github.com/junhoyeo/ranvier/pull/202). Third-party code retains its own licenses and notices. See [LICENSE](../LICENSE) and [third-party notices](../THIRD_PARTY_NOTICES.md).

## Verification and open settlement work

As of December 4, 2026, hosted GitHub Actions jobs were blocked by an account billing or spending-limit failure. For example, [#199](https://github.com/junhoyeo/ranvier/pull/199) records local Move and executor checks before its merge into the feature branch. Local runs do not replace hosted CI.

The full payment proof remains outstanding. The vault must pin the chain-adapted verifier. The [40,000-rao withdrawal](https://github.com/junhoyeo/ranvier/issues/31) remains unpaid; see also [#147](https://github.com/junhoyeo/ranvier/pull/147). These items are not resolved by local execution measurements.
