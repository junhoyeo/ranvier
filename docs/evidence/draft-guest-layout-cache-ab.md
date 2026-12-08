<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Historical draft guest layout-cache A/B test

This note preserves the execute-only result from #241 at `894b9dd914b159cefe38fa17f0f94ddff36710d9`.
It does not import the cache-on patch or change the canonical guest default.
The experiment changed the draft RV64 guest; native execution remained
cache-off. These observations do not qualify a production proof or Block-STM.

Baseline source was `67ad617ec6e94283ea99b81a1d3cbe0d6e1d1d6f` and treatment source was
`74e6f42471e9dcd8270e7a045ccbe38f48741ee7`. The historical pair used the same
fixture inputs. All eight measured runs exited zero. For each fixture, the
256 public bytes were identical between the off and on variants and matched
the retained `outbox-fix-e47e36e` reference. PGU is the SP1 executor's
estimated proving gas, not a fee or proof-generation measurement. The
executor logs include an insecure random number generator warning.

| Fixture | Off cycles | On cycles | Cycle change | Off PGU | On PGU | PGU change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 payment | 33,692,666 | 33,450,817 | -0.72% | 40,336,108 | 40,107,547 | -0.57% |
| 10 payments + withdrawal | 83,005,441 | 77,453,830 | -6.69% | 87,401,758 | 82,066,853 | -6.10% |
| 100 payments | 534,241,837 | 478,261,623 | -10.48% | 519,416,540 | 465,572,239 | -10.37% |
| 1 payment + withdrawal | 39,215,119 | 38,511,327 | -1.79% | 45,680,532 | 45,013,441 | -1.46% |

The separate, instrumented sequential runs reported the same witness-row
reads and transaction outputs on these fixtures. The block executor's own
read summary was not identical: hits omitted some module reads from that
summary. Unchanged witness rows do not establish that concurrent invalidation
or conflict detection works. No guest fixture exercised the checked-option
bypass or an in-batch module publication. The original study also lacked
closure, resource-group-member, same-name-type and missing-module layout
cases. Do not assume the result applies to other workloads or current `main`.

| Retained artifact | SHA-256 |
| --- | --- |
| Baseline ELF | `8ec7184e36d08a5ebe91d12b528e9b3e1237d7d02f701dd6c3bcce5d5eefdf50` |
| Treatment ELF | `450879d204c9981fbdb87e819655d58433bf7129c02aa323d2870ad8646e12c1` |
| Result summary | `bcc3ff206ac6ec4c8b00e80e7a5cd2dc4b89dbc70488ab7f73c60ba07340a715` |

These hashes identify local retained artifacts. No ELF, witness, signed
transaction, or local path is included. No proof was generated in the study.
