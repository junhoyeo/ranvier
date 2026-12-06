<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# V3 boundary reconciliation: implementation status

This is an unqualified design note, not settlement admission. The reader and
withdrawal-event primitives in this branch do not yet derive a boundary or
validate an execution. The verifier must authenticate the prior boundary, the
complete VM outputs, the framework and fee policy, and the relevant state.

For a kept user transaction, let G be the VM-derived gross fee, D the committed
storage-principal deposit, and R the committed storage-principal refund. Under
the proposed #276 epilogue, the physical fee transfer is net: G > R moves
G − R from the gas payer into the holding FA store; R > G moves R − G from the
holding store to the gas payer; equality moves nothing. The accepted prior
boundary is the starting point for cumulative fields. The owner decision for
the proposed v3 policy is to add gross G to `fee_account_transferred`, D to
`escrow_deposited`, and R to `escrow_refunded`. The proposed invariant is
holding FA balance = cumulative G − cumulative R, checked at every boundary.
It requires a compatible zero-balance genesis and excludes other holding flows.
No v2 behavior or prior accepted boundary is silently reinterpreted.

This interpretation must be aligned with #269 and the vault before it is
frozen or used for acceptance. It must not be inferred from a host-supplied
fee, principal, output or balance. D and R require attribution to committed
per-key metadata, including rollback and failure cleanup. Holding movements
require authenticated code, store identity and complete event/flow attribution.
The proposed policy freezes the holding store and reserves privileged transfer
access for the epilogue, but current #276 does not implement that policy. Freeze
alone is insufficient: pinned `coin::migrate_coin_store_to_fungible_store` can
process arbitrary accounts when enabled; it can migrate an existing holder
CoinStore through a no-event deposit and set the FA store's frozen flag to the
CoinStore flag. Admission must establish and preserve the relevant absence or
otherwise rule out this path, and audit all other privileged bypasses. The
framework, features, migration behavior and access authority need review and
actual VM tests before this invariant can be used.

The boundary implementation must test G > R, G = R and R > G, attempts at
public holder transfers, migration, privileged bypasses and rollback, and
must reconcile full Coin-plus-FA supply with consumed deposits and withdrawal
burns. Neither these claims nor integration tests exist yet in this branch.
