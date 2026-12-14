# Ranvier CLMM: draft math and accounting

First-party code in this package is licensed under AGPL-3.0-or-later; ported third-party code retains the licenses and notices in `LICENSE-THIRD-PARTY`.

This package is incomplete and must not hold assets. It includes object-backed pools and positions with mint, burn, collection, and swaps over local fungible assets. It includes single-hop swap entrypoints. Burn records principal owed; collection transfers it. It has not been audited.

The tick interface uses exact mathematical Q64.64 floor semantics rather than FlowX's intermediate-rounded prices. Its inverse excludes the maximum price. See `docs/clean-room/clmm-tick-math-interface.md` at the repository root and the comparison evidence under `docs/evidence/clmm-tick-comparison/`.

FlowX declares MIT in its package metadata but does not include a license file. The port includes third-party notices; the grant and source provenance need legal review.

## Full-math unit tests

The `tests/` directory contains the 20 Cetus integer-mate tests for each of
`full_math_u64` and `full_math_u128`. They call the local `flowx_clmm` modules.
All 40 test declarations, including assertions and `expected_failure` attributes,
match the pinned source in [LICENSE-THIRD-PARTY](LICENSE-THIRD-PARTY). The
historical 393-test result predates these files. From the repository root, run
these tests with the pinned Aptos CLI 7.11.1 and framework dependencies:

```sh
aptos move test --package-dir move-packages/ranvier-clmm --dev --skip-fetch-latest-git-deps --filter full_math_
```

## Proof-cost considerations

A future swap can read the pool, bitmap words, crossed tick records, asset stores and oracle state. Witness size and execution cost therefore depend on the number of ticks crossed, not just the number of transactions. Measure gas, witness rows and bytes, and guest cost on a local profile before setting admission policy. Existing payment-specific settlement effects and event allowlists do not establish correctness of swaps or liquidity operations. No proof or settlement support is implemented by this package.

## Asset listing and issuer trust

Only assets approved by the package administrator may be used to create pools. Approval requires review of the issuer's mint, burn, transfer and freeze authorities; those authorities must be immutable or explicitly trusted. Non-dispatchable assets can still have issuer-controlled capabilities that move, burn or freeze pool assets. The pool rejects dispatchable stores and checks exact received amounts per transfer, but this does not guarantee global conservation against issuer actions.

The approval list is append-only and applies when new pools are created. It does not delist assets or disable existing pools. A future delisting mechanism must prevent new exposure while preserving exits. The registry is initialized at first package publication; adding it to an already deployed package would require a migration.

Swaps are all-or-nothing: if the price limit is reached before the specified amount is filled, the transaction aborts. This differs from a partial-fill interface. There is no protocol fee; all swap fees accrue to LP fee growth, subject to rounding residuals. Router deadlines use inclusive absolute ledger-time seconds, separate from transaction expiry. Liquidity increases also require a caller-selected inclusive square-root-price interval to protect against unexpected initialization or price movement. This checks the current pool price, not oracle fairness or the historical creation price. Direct programmatic calls to pool functions do not enforce a deadline. Move unit tests do not test BCS entry argument decoding.

Pool pairs require descending lexicographic order of their 32-byte metadata addresses: X is the larger address, unlike Uniswap token0 ordering. The square-root price encodes the raw Y/X ratio. Never order display strings or silently swap assets without inverting the price and tick. Supported fee rates and tick spacings are 100/2, 500/10, 3000/60, and 10000/200; rates are in millionths. The 100/2 tier follows the upstream convention and remains subject to a listing decision before deployment. A module-controlled registry creates a named pool object from the ordered pair and fee tier, so duplicate pools at that identity are rejected. The registry signer capability remains private to the module.

`pool_address` validates the approved canonical pair and fee tier but only predicts an address; it does not prove a pool exists. `pool_exists` checks whether the pool resource exists. Pool creation is permissionless, so the first creator chooses the starting price. A funded integration must verify the expected pool identity and initial price and protect its first liquidity deposit against front-running. The registry capability is added to the `AssetPolicy` resource layout and requires a fresh package publication; it cannot be added to an existing published layout by rerunning `init_module` under a compatible upgrade.
