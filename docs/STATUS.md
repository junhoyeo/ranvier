# Implementation and work-in-progress status

This page summarizes measurements and draft work. Draft PRs are not part of main. Follow the linked PRs for scope, evidence, and updates.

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

The last result is about 17.6 times fewer steps than the rebuilt baseline for this capture. The Ed25519 gate compared 1,689 cases; finite tests do not prove equivalence for all inputs. The full payment guest has not been proved. The draft depends on machine-local dependency patches; [issue #197](https://github.com/junhoyeo/ranvier/issues/197) tracks a reproducible preparation path using the work in [#163](https://github.com/junhoyeo/ranvier/pull/163).

[PR #187](https://github.com/junhoyeo/ranvier/pull/187) proposes confirmed and finalized tiers and measures a batch guest. These measurements include direct reads, module warm-up, the Keccak precompile, and the bump allocator, but precede the later Ed25519 and memory optimizations.

| Batch | RV64 steps |
| --- | ---: |
| 1 payment | 45,241,308 |
| 1 payment + withdrawal | 55,813,247 |
| 10 payments + withdrawal | 142,519,096 |
| 100 payments | 1,021,566,207 |

The 100-payment fixture includes one kept abort and averages about 10.2 million steps per payment. A two-point fit of the 1- and 100-payment runs is about 35.4 million fixed steps plus 9.86 million per payment. A separate instrumented execution measured an 89,808,336-byte bump cursor after public-value commit for 100 payments; later allocations are excluded. Host sparse replays matched full-state transaction outputs and post roots at all four sizes. The measured guest's committed post root and output digest also matched; its draft public values are not the publication-v2 format. No batch proof was measured.

## DeFi proposals

The [umbrella issue #192](https://github.com/junhoyeo/ranvier/issues/192) tracks these draft changes. They require review and are not production-ready.

| Track | Draft | Current scope and limits |
| --- | --- | --- |
| AMM [#189](https://github.com/junhoyeo/ranvier/issues/189) | [#193](https://github.com/junhoyeo/ranvier/pull/193) | Concentrated liquidity, a router, and pool custody; 220 Move tests. Stacked on #194. Further security review, deployment and proof-cost qualification remain. |
| Lending [#190](https://github.com/junhoyeo/ranvier/issues/190) | [#195](https://github.com/junhoyeo/ranvier/pull/195) | Local lending port and package-publishing work. See the PR for its integration and review limits. |
| Ethereum wallet [#191](https://github.com/junhoyeo/ranvier/issues/191) | [#198](https://github.com/junhoyeo/ranvier/pull/198) | Typed-action authentication prototype. Its wrapper and chain-specific execution remain incomplete. |
| Shared prerequisites | [#194](https://github.com/junhoyeo/ranvier/pull/194) | Local assets, oracle interface, and package-publishing probe. |

## Verification and open settlement work

Hosted GitHub Actions jobs are blocked by an account billing or spending-limit failure. Merges were gated locally using the commands in `.github/workflows/verify.yml`; local runs do not replace hosted CI.

The full payment proof remains outstanding after the reboot. The vault must pin the chain-adapted verifier. The 40,000-rao withdrawal remains unpaid. These items are not resolved by local execution measurements.
