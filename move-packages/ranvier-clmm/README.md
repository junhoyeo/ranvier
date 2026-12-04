# Ranvier CLMM: draft math and accounting

This package is incomplete and must not hold assets. It includes object-backed pools and positions with mint, burn, and collection accounting over local fungible assets. It has no swap, router, or user entrypoints. Burn records principal owed; collection transfers it. It has not been audited.

The tick interface uses exact mathematical Q64.64 floor semantics rather than FlowX's intermediate-rounded prices. Its inverse excludes the maximum price. See `docs/clean-room/clmm-tick-math-interface.md` at the repository root and the comparison evidence under `docs/evidence/clmm-tick-comparison/`.

FlowX declares MIT in its package metadata but does not include a license file. The port includes third-party notices; the grant and source provenance need legal review.

## Proof-cost considerations

A future swap can read the pool, bitmap words, crossed tick records, asset stores and oracle state. Witness size and execution cost therefore depend on the number of ticks crossed, not just the number of transactions. Measure gas, witness rows and bytes, and guest cost on a local profile before setting admission policy. Existing payment-specific settlement effects and event allowlists do not establish correctness of swaps or liquidity operations. No proof or settlement support is implemented by this package.
