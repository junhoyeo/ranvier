# General user-output checks (draft)

This branch is source-only. It does not activate a guest, change the existing payment proof, establish a module-publication rule, or replace the exact issuance checks in #205.

The general execution entry must authenticate the pinned execution and verifier identity, all module provenance, and the pre/post state before invoking these checks. Missing or mismatched verifier identity rejects: no cold fallback. Ordinary transactions reject reserved-address code writes, protected on-chain configuration writes and epoch/reconfiguration events. Other code writes require separate same-transaction VM publication evidence. The list is a defense in depth, not a proof of exhaustive governance authorization. Framework and VM capability semantics remain the authority boundary; ordinary tables and unrelated group members are not banned.

Authenticated pre/post TaoCoin supply must be read from both legacy Coin and the paired fungible-asset supply, with checked addition. Each transaction must satisfy `after = before - profile_fee_burn - validated_withdrawal_outbox`. The authenticated spec pins fee semantics: burn profile subtracts its derived burn; transfer-to-holder subtracts zero. Conversion between representations is allowed. Issuance is a distinct system operation and retains #205's exact effect checks and deposit addition. Neither a caller-provided fee nor outbox amount is authority.

A future governance spec upgrade must pause ordinary transactions and re-verify every module, including framework modules, in metered system batches respecting dependencies and strongly connected components before resuming. This branch does not implement upgrades.
