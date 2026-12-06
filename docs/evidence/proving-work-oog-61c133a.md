<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Direct-call out-of-gas control

This is a local diagnostic control, not a transaction, proof, fee or rollback
qualification. It uses the same frozen `61c133a` production-shaped direct-call
meter and guest described in [the positive-run evidence](proving-work-real-gas-61c133a.md).
The input is arithmetic N=100, seed 1, expected result 81,771,313, and a
synthetic budget of one external gas unit. The input is 35 bytes. Native and
guest report the exact same 478-byte receipt with Move `OUT_OF_GAS`, no
substatus, at `0xbec1::work` function definition 0 offset 10. The SDK mock
execution public bytes also match the receipt.

At gas feature version 43 and scale 1,000,000 internal per external gas, the
initial balance was 1,000,000 internal. Loading charged 116,334; the remaining
883,666 was charged during the body, leaving zero. Metered I/O and storage fee
were zero. Out-of-gas clamping does not measure the work that would have been
requested after exhaustion.

The RV64 runner and SDK mock execution both exited 0 because the diagnostic
successfully *reported* a Move failure. The RV64 runner reported 10,486,447
clocks; SDK reported 10,486,447 instructions and 9,245,562 normalized PGU.
Both emitted the insecure-RNG warning. Guest exit zero is not transaction
success or a kept OOG receipt. The failure path skips effects materialization,
and its longer debug-status receipt also changes whole-guest work. Native
and guest logs, inputs, receipts and PGU output are retained in
`/Users/junhoyeo/ranvier-worktrees/proving-cost-work-gas-evidence-61c133a/`.
No proof, full Aptos transaction comparison, paid fee, rollback, or batch
bound is established.
