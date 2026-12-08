<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Historical module-loading and publish-size calibration

This note preserves selected single-host, execute-only diagnostics for #262,
#263, and #268. It does not import the old research overlays or change current
execution. These samples do not qualify a proof, fee, size limit, or upper
bound. No live-chain transaction or proof generation was part of the runs.

## Module loading

The finished runs used detached diagnostic source
`7a86aa2ac4d8350e1e6dc7e11f67cdea95868491` and local overlays, not the exact
#262 PR head `9be483f55506f875d6eec9455323d94c3c20276e`. Native and guest
verifier builds differed. The fixture checks compared full and sparse
execution; each measured guest exited zero and its 1,664 public bytes matched
the profile's recorded expectation byte-for-byte. SP1 reported an insecure
random number generator warning. PGU is estimated normalized proving gas;
`gas_used` is Aptos transaction gas.

| Case | User modules read | `gas_used` | Witness bytes | Guest clocks | Estimated PGU |
| --- | ---: | ---: | ---: | ---: | ---: |
| fanout-1 | 2 | 3 | 123,180 | 28,633,382 | 36,103,892 |
| fanout-100 | 101 | 12 | 241,537 | 48,306,874 | 59,248,978 |
| fanout-200 | 201 | 21 | 369,513 | 68,831,563 | 83,323,583 |
| chain-100 | 101 | 12 | 241,527 | 47,036,961 | 58,230,870 |

The 500- and 767-module single-package setups were discarded with
`EXCEEDED_MAX_TRANSACTION_SIZE`. Staged preparation of the larger case
also stopped: publication 6 returned a kept `EXECUTION_LIMIT_REACHED`
error. None of these larger workloads reached the measured call.

## Publish size

The retained capture manifest identifies source
`29485ce51b340ea2c87cdc5e3001ace1e9962e94` (#263). The table distinguishes
original guest records from later verifier-fix reruns of retained captures.
All selected records exited zero. These are observations for individual
executions, not a matched performance comparison or a maximum. The padded
one-module variant has a compile record, not a guest result. No run is
attributed to the exact #268 generator head
`1c1e7ad0a4ef996f62b3845ca96b2a511963a0d4`.

| Case | Build family | Guest clocks | Wall ms | Public bytes |
| --- | --- | ---: | ---: | ---: |
| baseline | Original | 34,301,408 | 3,617 | 2,538 |
| one-big-match | Original | 45,745,344 | 4,744 | 14,318 |
| fixed-match100 | Verifier-fix rerun | 99,775,932 | 10,579 | 60,392 |
| fixed-match1000 | Verifier-fix rerun | 134,780,241 | 13,985 | 62,759 |
| fixed-near | Verifier-fix rerun | 178,420,364 | 18,262 | 65,655 |

## Retained fingerprints

These SHA-256 values identify local evidence. They do not make the evidence
available or establish the source-to-ELF chain. No raw captures, journals,
proof inputs, or workstation paths are included.

| Artifact | SHA-256 |
| --- | --- |
| fanout-1 guest public bytes | `ec20459fe7954387ea46835caec64c2937a08cfb34f097059db3d61e40aef8ad` |
| fanout-100 guest public bytes | `1460ec6792944bcc8114b43f056012043123f77dba9df0599f9b21f88d3228e1` |
| fanout-200 guest public bytes | `68d0c9fc3bb33ee928ab3feadbe7b7104a8f91ef97d236aaba56d3a111c047f5` |
| chain-100 guest public bytes | `873a91c3353507743767b77d5b69f5574e9f295ab2b0c1ead50263380dc87dd0` |
| Publish-size capture manifest | `18558a10343508bfafdc2ea3d94d01fceaf49389cb5020a5d8a3f4f6a4f0b66b` |
| Verifier-fix rerun instructions | `4b89278fad9211d4ff2feac72d3ed61180e5d4f795017be3a2b40d202d9b8598` |
| Repeated offline comparator receipts | `b864e096f39e033e7fb876f2fcb3e3cf8c78dfbeaa6aa11c4750d36a68e29670` |

Future calibration must isolate the harness from default execution, pin the
source/ELF and verify the same inputs on both hosts. Do not treat setup
failures as successful oversized calls or reuse these samples as coefficients
without the separate calibration gates.
