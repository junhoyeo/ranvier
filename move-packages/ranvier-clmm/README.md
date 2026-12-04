# Ranvier CLMM: draft math and accounting

This package is incomplete and must not hold assets. It includes object-backed pools and positions with mint, burn, collection, and swaps over local fungible assets. It includes single-hop swap entrypoints. Burn records principal owed; collection transfers it. It has not been audited.

The tick interface uses exact mathematical Q64.64 floor semantics rather than FlowX's intermediate-rounded prices. Its inverse excludes the maximum price. See `docs/clean-room/clmm-tick-math-interface.md` at the repository root and the comparison evidence under `docs/evidence/clmm-tick-comparison/`.

FlowX declares MIT in its package metadata but does not include a license file. The port includes third-party notices; the grant and source provenance need legal review.

## Proof-cost considerations

A future swap can read the pool, bitmap words, crossed tick records, asset stores and oracle state. Witness size and execution cost therefore depend on the number of ticks crossed, not just the number of transactions. Measure gas, witness rows and bytes, and guest cost on a local profile before setting admission policy. Existing payment-specific settlement effects and event allowlists do not establish correctness of swaps or liquidity operations. No proof or settlement support is implemented by this package.

## Asset listing and issuer trust

Only assets approved by the package administrator may be used to create pools. Approval requires review of the issuer's mint, burn, transfer and freeze authorities; those authorities must be immutable or explicitly trusted. Non-dispatchable assets can still have issuer-controlled capabilities that move, burn or freeze pool assets. The pool rejects dispatchable stores and checks exact received amounts per transfer, but this does not guarantee global conservation against issuer actions.

The approval list is append-only and applies when new pools are created. It does not delist assets or disable existing pools. A future delisting mechanism must prevent new exposure while preserving exits. The registry is initialized at first package publication; adding it to an already deployed package would require a migration.

Swaps are all-or-nothing: if the price limit is reached before the specified amount is filled, the transaction aborts. This differs from a partial-fill interface. There is no protocol fee; all swap fees accrue to LP fee growth, subject to rounding residuals. Router deadlines use inclusive absolute ledger-time seconds, separate from transaction expiry. Direct programmatic calls to pool functions do not enforce a deadline. Move unit tests do not test BCS entry argument decoding.
