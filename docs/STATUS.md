# Implementation and work-in-progress status

Status as of December 4, 2026. Measurements refer to the linked draft PRs and their pinned fixtures; later changes may supersede them. Draft PRs are not part of main. Follow the linked PRs for scope, evidence, and updates.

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

The last result is 5.34% of the rebuilt baseline for this capture, an 18.73x baseline-to-result ratio. The Ed25519 gate compared 1,689 cases; finite tests do not prove equivalence for all inputs. The full payment guest has not been proved. The draft depends on machine-local dependency patches; [issue #197](https://github.com/junhoyeo/ranvier/issues/197) tracks a reproducible preparation path using the work in [#163](https://github.com/junhoyeo/ranvier/pull/163).

[PR #187](https://github.com/junhoyeo/ranvier/pull/187) proposes confirmed and finalized tiers and measures a batch guest. The first column uses base `b65cb5a`, before Ed25519 and the later memory optimizations. The second uses base `79cb786`, with all nine optimizations above. On final batch tip `e2773b4`, the offline host tests and example builds passed; external-corpus tests remained ignored.

| Batch | Earlier RV64 steps | Nine-optimization RV64 steps |
| --- | ---: | ---: |
| 1 payment | 45,241,308 | 33,782,791 |
| 1 payment + withdrawal | 55,813,247 | 39,644,410 |
| 10 payments + withdrawal | 142,519,096 | 86,122,682 |
| 100 payments | 1,021,566,207 | 564,511,888 |

The 100-payment fixture includes one kept abort. It averages about 10.2 million steps per payment on the earlier base and 5.65 million on the later base. Separate instrumented executions measured bump cursors of 89,808,336 and 90,151,728 bytes, respectively, after public-value commit for 100 payments; later allocations are excluded. On the later base, host sparse replays matched full-state transaction outputs and post roots at all four sizes. The guest's committed post root and output digest also matched, and its complete 256 draft public bytes matched the prior guest. This measurement format is not the publication-v2 format. No batch proof or prover memory was measured.

## DeFi proposals

The [umbrella issue #192](https://github.com/junhoyeo/ranvier/issues/192) tracks these draft changes. They require review and are not production-ready.

| Track | Draft | Current scope and limits |
| --- | --- | --- |
| AMM [#189](https://github.com/junhoyeo/ranvier/issues/189) | [#193](https://github.com/junhoyeo/ranvier/pull/193) | Concentrated liquidity, a router, and pool custody; 220 Move tests. Stacked on #194. Further security review, deployment and proof-cost qualification remain. |
| Lending [#190](https://github.com/junhoyeo/ranvier/issues/190) | [#195](https://github.com/junhoyeo/ranvier/pull/195) | Local lending port and package-publishing work. See the PR for its integration and review limits. |
| Ethereum wallet [#191](https://github.com/junhoyeo/ranvier/issues/191) | [#198](https://github.com/junhoyeo/ranvier/pull/198) | Typed-action authentication prototype. Its wrapper and chain-specific execution remain incomplete. |
| Shared prerequisites | [#194](https://github.com/junhoyeo/ranvier/pull/194) | Local assets, oracle interface, and package-publishing probe. |

## Verification and open settlement work

As of December 4, 2026, hosted GitHub Actions jobs were blocked by an account billing or spending-limit failure. For example, [#199](https://github.com/junhoyeo/ranvier/pull/199) records local Move and executor checks before its merge into the feature branch. Local runs do not replace hosted CI.

The full payment proof remains outstanding. The vault must pin the chain-adapted verifier. The [40,000-rao withdrawal](https://github.com/junhoyeo/ranvier/issues/31) remains unpaid; see also [#147](https://github.com/junhoyeo/ranvier/pull/147). These items are not resolved by local execution measurements.
