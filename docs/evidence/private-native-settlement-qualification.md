<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Private native-chain settlement qualification

This records the completed, synthetic private 498-chain run reported in
[PR #205](https://github.com/junhoyeo/ranvier/pull/205#issuecomment-7466447588).
It does not qualify public settlement, production vault funding, or the v3
transition. The original draft's pre-deposit observations are not the outcome
of this run.

The private vault accepted the A and B proof submissions. The B withdrawal at
block 4241 paid 40,000 rao to the designated test beneficiary. Control of that
beneficiary was not established. Immediately after the withdrawal, the vault
held 1,000,060,500 rao: 1,000,060,000 rao of boundary supply plus the 500 rao
existential deposit.

Offline verification used a stored GRANDPA justification at block 4608. It
checked ancestry to the claim, the `Redeemed` receipt, the parent and post-state
roots, the vault and recipient balances, both spent markers, and the payment
counters. Results are conditional on the pinned private runtime, verifiers,
and evidence assumptions. An identical-calldata replay reverted in an RPC
simulation; that replay result was not authenticated by the offline check.

| Retained artifact | SHA-256 |
| --- | --- |
| Offline payout verification result | `51c6f1d4eaffeb817834b24bf3abbbe47a4f53e59baba3d2ac118b40efe703c4` |
| GRANDPA export used for the payout check | `4eda8b878dbb0b3fa0371dffeff1c238ead9a95d098ab9581c887629c6e20d60` |
| Detailed qualification report | `c79a3bc2dbc3e69a7c2f77bb0ec94f2f1de6227b710e9c05fd3846bfe75e6c7d` |

The hashes identify retained evidence, not a public reproduction package. No
signed transaction, raw chain export, witness, credential, or local path is
included. This report does not authorize a node restart, transaction, or
additional proof run.
