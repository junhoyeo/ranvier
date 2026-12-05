<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Escape v3 accounting draft

This is an abstract internal accounting component, **not a deployable vault**.
It does not authenticate any inputs, verify proofs, custody or transfer funds,
or implement the exit claim codec. The test harness is deliberately unsafe and
is never production code. Existing v2 contracts are unchanged.

A safe integration must atomically source every frozen field from its own
proof-admitted settlement and immutable custody inbox, prohibit admission and
deposits once frozen, and authenticate each deposit refund and each accepted
outbox right. Exit verification must bind the full JMT account balance and
recipient to the frozen root and version using the final pinned guest and
verifier. Nullifiers must cover every pre-freeze and post-freeze ordinary
outbox delivery; this component cannot establish that by itself. Every debit,
nullifier, actual native payout, and balance/reserve check must be atomic.
The reserve must also include the chain-specific existential deposit, which
is not principal and is intentionally not tracked here. The timeout is 21,600
proposed L1 blocks from deployment or last proof-accepted head, not elapsed
wall time. The exact exit codec and production integration remain open.
Do not deploy or fund this draft.
