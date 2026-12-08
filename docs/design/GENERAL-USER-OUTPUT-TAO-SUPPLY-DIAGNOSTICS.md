<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Historical TAO supply diagnostics

These tests preserve two checks from #223 (`0858e6ec`) without changing the
per-output guards or adding an admission path. They run only in the executor's
test build.

- The paired metadata and reverse conversion map must agree that `0xa`
  represents `0x1::tao_coin::TaoCoin`.
- Under the historical fee profiles, the combined legacy coin and fungible
  supply must equal the recorded total. The delta subtracts the withdrawal
  and, in the burn profile only, the fee burn. Missing supply, underflow, and
  an incorrect delta are rejected.

The tests use synthetic state and amounts. They do not authenticate input state,
qualify issuance, bind production fee policy, or check a settlement transition.
An authoritative check would need an authenticated execution context and
pre/post views, a fee derived from the pinned fee profile, and withdrawal
amounts derived from validated outputs and the outbox. The historical profiles
do not establish v3 accounting.
