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
boundary is the starting point for cumulative fields. Under the owner decision
for the existing #270 layout, add max(G − R, 0) to
`fee_account_transferred`, add D to `escrow_deposited`, and add the full R to
`escrow_refunded`. In particular, a net outgoing transfer is not subtracted
from the unsigned cumulative inflow field. Donations are not included in
these cumulative fields.

This interpretation must be aligned with #269 and the vault before it is
frozen or used for acceptance. It must not be inferred from a host-supplied
fee, principal, output or balance. D and R require attribution to committed
per-key metadata, including rollback and failure cleanup. Holding movements
require authenticated code, store identity and complete event/flow attribution.
The #276 transfer path emits nonzero FA withdraw/deposit events, but pinned
framework code also has no-event FA deposit paths. Global event completeness
therefore requires a reachability argument for the exact admitted profile. FA
events identify a store and amount, not their counterparty. A nonnegative
residual of the final holding balance cannot rule out offsetting unauthorized
debits.

The boundary implementation must add tests for G > R, G = R and R > G,
donations and unauthorized/offsetting movements, and must reconcile full
Coin-plus-FA supply with consumed deposits and withdrawal burns. Neither these
claims nor integration tests exist yet in this branch.
