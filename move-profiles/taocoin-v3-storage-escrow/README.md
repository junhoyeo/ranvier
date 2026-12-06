# V3 storage escrow framework draft

This overlay is unqualified and has not been built or tested. It does not change
historical framework materialization or initialize its escrow resource. It must
not be activated or used for funded execution.

`unified_epilogue_v3` accepts VM-derived `deposit` and `refund` after the two
signers. The VM must authenticate the exact framework and use committed per-key
metadata, not transaction-supplied values or the informational fee statement.
The resource holds reserved principal and earned fees; excess holding balance is
not earned. After checking gross affordability, settlement transfers the net
amount between the actual gas payer and holding store without minting. Refunds
above the old reserve and deposits above gross abort.
There is no payout function. This draft rejects permissioned senders and payers
and requires default-to-FA gas operations. Both restrictions must be part of the
admitted v3 execution spec and tested; they are not compatibility claims.

`initialize_storage_escrow` is friend-only and asserts balance backing, but does
not establish that reserve equals all live storage deposits. Genesis and anchor
verification must establish that equality, audit system-created deposits, and
pin V2 storage pricing, refund behavior, positive user gas price and the patched
VM before this code can be admitted. The existing legacy paths stay unchanged.

Materialize with `python3 tools/materialize_v3_storage_escrow.py --upstream
/path/to/pinned-aptos-core --out /path/to/new-source`. Native ABI integration,
real VM success/abort/sponsor tests and independent review remain required.
