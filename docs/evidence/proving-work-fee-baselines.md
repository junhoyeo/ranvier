<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Local fee and execution baselines

These are historical local fixtures, not fee quotes or a calibrated fee policy. The payment, CLMM, Aave, wallet and publication fixtures have different transactions, parent states, code and guest boundaries. Do not pair their numbers as if they were measurements of the same transaction. The available measurements do not establish fee coverage of proving costs or the effect of any gas-schedule calibration on payer fees. No exchange rate or monetary proving price is assumed here.

## Chain-184 payment

The unbacked chain-184 fixture has parent state version 7 and executes a signed vector containing an Alpha payment of 17 raw units and a second payment that keeps abort code 204. The vector SHA3-256 is `6991b647291b5f9ea6718eb83dc2c71ba6ab9a761d4cb544afead8cfa82fb872`. The values below are test TaoCoin raw rao, not live-chain prices. At repository revision `1dd11b3`, [`proofs/chain184-payment-qualification/native-facts-source.json`](../../proofs/chain184-payment-qualification/native-facts-source.json), [`chain184-sparse-signed-native.md`](chain184-sparse-signed-native.md), and [`chain184-alpha-native-projection.md`](chain184-alpha-native-projection.md) record:

| Transaction | Gas used | Gas price, rao/unit | Payer gross, rao | New refundable principal, rao | Non-storage remainder, rao | Storage refund, rao |
|---|---:|---:|---:|---|---:|---:|
| Payment success | 1,461 | 100 | 146,100 | 120,000 slot + 24,320 bytes | 1,780 | 0 |
| Budget abort 204 | 7 | 100 | 700 | 0 | 700 | 0 |

The payment's 144,320 storage charge is already included in the gross charge. Payer net debit equals gross minus any storage refund; here both refunds are zero. Refundable principal is not an immediate refund, and the holding transfer is not all earned revenue while that principal remains refundable. This fixture does not qualify a general refund or escrow policy.

For the same pinned payment window, the separate #188 guest execution at tip `1d71844` reported 38,596,533 RV64 steps and 45,444,218 SP1 proving gas units (PGU); see [`docs/STATUS.md`](../STATUS.md). That result covers the whole two-transaction guest, not an individual payment's Move gas or a proof-generation cost.

## CLMM native execution and publication

[`clmm-execution-profile/README.md`](clmm-execution-profile/README.md) records an in-memory sequential Aptos VM run based on `19f5a54` plus the instrumentation and fixture changes committed with that evidence, using Aptos CLI 7.11.1 and framework revision `e33e3c1`. Signed transactions use gas price 100 and max gas 2,000,000. These are local Aptos fixture units, not test TaoCoin charges. The README identifies the historical source and package hashes; the results predate later license-header and package-metadata changes.

| Signed transaction | Gas used |
|---|---:|
| Pool create | 2,663 |
| Position open | 986 |
| Mint | 1,802 |
| Swap, 0 initialized boundaries crossed | 33 |
| Swap, 1 initialized boundary crossed | 40 |
| Swap, 2 initialized boundaries crossed | 45 |
| Burn | 20 |
| Collect | 20 |

The no-cross swap uses 100 X; the one- and two-cross fixed-argument fixture entries use 4,000 and 13,000 X. Different wrapper shapes, forked prestates and transaction sizes limit comparisons. This native profile has separate open and mint transactions; it is not the same fixture as the #208 scratch guest's combined open-and-mint action. The evidence does not report the payer's storage principal, refund or non-storage fee split for these rows.

The same evidence records six signed CLMM staging and publication transactions with gas used 17,597, 2,410, 4,283, 4,182, 6,756 and 39,712, respectively. The separately published staging helper used 3,013 gas and is excluded from that sequence. This is the historical 20-module package, not evidence of guest-side publication or a proving measurement.

The distinct synthetic 40-module experiment in [`docs/design/defi-local-publish-profile.md`](../design/defi-local-publish-profile.md) reports a 121,680-byte one-shot publish discarded at the transaction-size limit with zero gas used. Five successful staged transactions used 19,851, 13,781, 13,786, 16,908 and 66,274 gas; the separately published staging helper used 3,013. These synthetic functions are not Aave or CLMM code. The document does not report a per-transaction fee split or a publication proof.

## Aave diagnostic

The following evidence is in draft #208 at exact commit [`0744994e2f497355e025cada66550e3a580bfd48`](https://github.com/junhoyeo/ranvier/tree/0744994e2f497355e025cada66550e3a580bfd48), not in `1dd11b3` main. The original scratch captures use a local simulated Aptos genesis, mock assets and disabled feature 36; see its [`Aave evidence manifest`](https://github.com/junhoyeo/ranvier/blob/0744994e2f497355e025cada66550e3a580bfd48/tools/defi-settlement-scratch/aave-supply/evidence/manifest.json) for signed-input and output hashes and [`measurements.md`](https://github.com/junhoyeo/ranvier/blob/0744994e2f497355e025cada66550e3a580bfd48/docs/evidence/defi-settlement/measurements.md) for scope. The local capture source sets gas price 100 and max gas 2,000,000. The supply fixture mints 1,000,000,000 raw mock units and supplies 100,000,000 after 26 signed setup transactions. The liquidation requests 50,000,000 raw debt units; its actual effects are described in the evidence.

| Signed action | Native gas used | Cold guest PGU | Assumption-only warm guest PGU |
|---|---:|---:|---:|
| Supply | 1,137 | 152,243,978 | 52,539,044 |
| Withdraw | 40 | 150,004,163 | 51,264,937 |
| Borrow | 621 | 173,733,568 | 61,951,603 |
| Partial repay | 43 | 151,933,639 | 52,788,368 |
| Liquidation | 610 | 180,004,927 | 67,328,062 |

The original assumption-only warm guest commits the SHA3 hash of its serialized output vector, matched to the native projection, not the raw full output; a later instrumented guest is a different measurement. Warm runs assume prior module verification and do not establish it. These are separate local mock executions with caller-supplied roots, not a chained settlement proof. Payer gross charges and storage/refund splits are not published in the cited manifest; the gas and PGU columns are different units and do not by themselves establish a fee split.

## Ethereum wallet diagnostic

Draft #208's [`AA scratch README`](https://github.com/junhoyeo/ranvier/blob/0744994e2f497355e025cada66550e3a580bfd48/tools/defi-settlement-scratch/aa-supply/README.md) and [`golden vector`](https://github.com/junhoyeo/ranvier/blob/0744994e2f497355e025cada66550e3a580bfd48/tools/defi-settlement-scratch/aa-supply/vectors/golden.json) describe an EIP-712 derivable-account no-op Supply, not an Aave supply. Its signed message specifies 1,234,567 raw mock USDC units, max gas 10,000 and gas price 100 in the local APT fixture. The positive transaction's cold and assumption-only warm guest executions reported 157,180,441 and 53,412,232 PGU. A modified-signature control produced a native discard and 124,922,751 cold PGU; guest exit zero reports the discard, not transaction acceptance. The guest outputs matched the native outputs. The inspected evidence does not publish numerical native gas used, gross payer charge or refundable/non-storage split for the positive wallet transaction.

These #208 measurements are SP1 mock executions, not proofs, proof times or monetary costs. The roots are caller supplied; the warm assumptions, production admission, bytecode reproducibility and entropy are not qualified. No guest-side package publication or cross-fixture fee-coverage result is established.
