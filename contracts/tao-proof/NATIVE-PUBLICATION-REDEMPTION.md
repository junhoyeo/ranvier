# Native publication redemption (source only)

`NativePublicationRedemption` extends the #181 `NativePublicationSettlement` with the redemption side: it pays native TAO for one outbox leaf of an accepted head exactly once. The claim checks are the #140 `AbstractTaoClaims` checks applied to this contract's own accepted state, and the native movement is the #145 pattern: `transferKeepAlive` to the raw AccountId32 beneficiary with exact before/after free-balance debit and credit checks, and a revert rolling the transfer, the nullifiers, and the delivery counters back together.

This is source-only local work. It has not been compiled or tested here (the disk floor blocked builds); the Foundry tests are written as negative controls plus the reserve invariant and must be run before anything else is claimed about them. No admin, mint, factory, proxy, upgrade path, mock verifier, or positive mock acceptance exists, and no payout is reachable without an accepted head, which requires a real v2 guest proof that does not exist.

## The born-pinned custody pair

Custody and settlement are one immutable code-pinned pair created in a single deployment. The redemption constructor deploys `NativePublicationInbox`, which receives driver deposits, requires the vault's native free balance to rise by exactly the deposited rao around an internal value forward, and records the ordered deposit prefix and the publication storage the inherited admission reads. The inbox's immutable `VAULT` is the redemption and its immutable publication predecessor is the settlement genesis head; the settlement side pins the deployed inbox as both the deposit-records source and the publication source, with the inbox's deployed runtime codehash. Neither half has any second construction, admin, or upgrade path.

This removes the caller-supplied records pin that the #181 document criticized, but it does not make the pair audited or qualified: the pin proves exact code and a shared birth, nothing more. The inbox is a private development-chain artifact: chain 42 only, driver-gated deposits, and like the #180/#181 fixtures its immutable predecessor limits it to genesis successors, so it is not a reusable production inbox and cannot publish against an advanced head.

The vault accepts native value only from the pinned inbox (`receive` rejects any other sender), so its mapped native account can only hold the forwarded deposit stream minus paid claims. Forced external credit that bypasses `receive` (self-destruct style) can only create surplus; surplus never adds payable principal because claims are leaf- and boundary-bounded.

## Reserves

The inherited admission's conservation check forces, at every accepted boundary, consumed rao = minted supply + issued deposit refunds + issued withdrawals. Therefore

held native principal = unconsumed deposits + supply + unpaid withdrawals + unpaid deposit refunds

where unconsumed deposits are the inbox's complete recorded cumulative prefix beyond the accepted consumed prefix, supply is the accepted boundary's TaoCoin supply, and unpaid amounts are the issued counters minus `paidWithdrawals` and `paidRefunds`. Fee-account and escrow flows live inside the represented supply and are not separate vault obligations. `reserveAccounting()` exposes exactly this decomposition, and it equals the #140 coverage quantity (complete principal minus paid) the claim path enforces as a fail-closed inequality before and after the transfer.

## The claim

`claim` fails closed in this order: no accepted head; the inbox's codehash, instance, and `VAULT()` re-pins; leaf instance, nonzero height at most the accepted height, and epoch at most the accepted epoch (a current upper bound only, not a per-height historical lookup, inherited from #140); inclusion of the leaf against that height's accepted outbox root with the exact positional witness; both the `(height, index)` and intent nullifiers; then the vault's mapped source account must exist and must not equal the beneficiary, rejecting the undeliverable self-mapped payout; then solvency, the delivery bound against the accepted boundary's issued total, both nullifiers, and only then `transferKeepAlive` from the vault's own mapped account, followed by the exact native delta checks and a final solvency check. Leaf validity (nonzero amount, nonzero beneficiary, known kind) is enforced inside the canonical leaf encoding. Historical height and epoch are authenticated by the leaf itself through that height's accepted outbox root, so correctness depends on a qualified guest deriving them; this contract verifies inclusion, not leaf semantics.

## Tests and what they cannot show

The Foundry tests use simulated precompile controls and the real pinned SP1 v6.1 verifier, which rejects every locally producible proof, so no accepted head ever exists in them. They cover: the born-pinned pair, forwarded deposits with exact reserve reconciliation, the canonical deposit digest chain, the no-head claim rejection leaving all state unchanged, rejection of unsolicited vault value, inbox intake rejections, rollback of an inexact forward, the rejected-proof path leaving head and reserves unchanged, the inherited disabled legacy submit, the verifier pin, and the non-payable claim. The test file's header lists what requires a real accepted proof: every positive payout, exactly-once replay enforcement, post-head inclusion and beneficiary rejections, delivery and coverage rejections, the live exact-transfer delta and its atomic rollback, historical-height claims, and the reserve identity across a head advance.

## Limits before any funded activation

- No v2 guest proof exists; no positive proof acceptance has ever been shown for this wiring, and the standard-EVM SP1 v6.1 verifier has not been qualified on Subtensor 498 target precompiles. The pins bind identity, not audit.
- The nested-transfer rollback this contract relies on was observed on spec 498 only for the separate `NativeRollbackObservation` experiment on branch `test/observe-native-subcall-rollback` (not merged here); the #145 constructor-path rollback remained unqualified. Re-qualify rollback for this contract's exact claim path on the exact runtime.
- The tests' precompile controls model the observed unified-balance relationship (native free balance in rao equals EVM wei balance divided by 1e9); they are not Subtensor evidence, and real 498 semantics must be re-verified for this pair.
- Deposit intake is driver-gated and chain-42-gated; a funded shape needs a qualified permissionless intake, and the inbox's genesis-successor-only publication limit must be replaced by a reusable publisher.
- The reserve identity assumes value enters only through the pinned inbox; exact equality is an expectation, the enforced condition is the fail-closed inequality, and liveness of `transferKeepAlive` (keep-alive semantics can block complete depletion) remains unaudited.
- Compile, format, and run `forge test --offline --root contracts/tao-proof` and the full rejection/replay matrix with a real accepted proof before any funded deployment; independent review and deployment verification remain necessary.
