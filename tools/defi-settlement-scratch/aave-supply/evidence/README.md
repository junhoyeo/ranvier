# Local Aave diagnostic evidence

These are local diagnostic execution logs and input/output SHA-256 manifests,
not fixtures, proofs, or production evidence. The actual private key, input
transactions, state snapshots, witnesses and compiled binaries are excluded.
All logged guest exits were zero, and each decoded public output exactly
matched its independently generated native expected bytes. Native capture
also checked full/sparse output and root parity and missing, extra, altered,
and wrong-root witness controls.

Cold means un-warmed original guest. Warm means legacy process-global module
hash warm-up; it assumes the parent modules had been verified and is **not**
the newly scoped verify-once implementation. The latter is not measured here
unless separate scoped logs are added. PGU, cycles, and native Aptos gas are
distinct measures; neither diagnostic is a proof-generation cost.

Supply, withdraw, borrow and repay are local mock-asset transactions. The
liquidation uses a separate liquidator, a 1-second simulated genesis clock,
two mock reserves, a signed borrower supply and borrow, and a signed local
oracle price drop. The liquidation request was 50,000,000 raw debt units;
independent event decoding reported 9,523,810 actually covered, 40,476,190
remaining deficit, and 100,000,000 collateral units in the liquidation event.
These are raw fixture units, not real assets. The original source worker did
not independently perform that event decoding; preserve the separate audit
and its evidence when integrating.

Sources use Aptos 7.11.1, #195 package port, and an Aptos local simulated
account model with feature 36 disabled. No accepted chain head, production
oracle, lending-effect proof, settlement or safety property is established.
