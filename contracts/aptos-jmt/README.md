# Experimental Aptos sparse proof primitive

This is not an exit verifier, balance resolver, or payout authority. The caller must authenticate the finalized root, independently derive the physical key from the intended account and exact Move type, and interpret the authenticated `StateValue`. A caller-supplied key, value or root is not exit authority. No contract in this directory may authorize a claim.

`AptosSparseMerkle` follows the pinned Aptos upstream proof at revision `e33e3c1b9e8c4780b488df66fed58ee990de8b16`. It calls the spec-498 FIPS SHA3 precompile at `0x0400`, validates canonical persisted value encoding, and verifies inclusion or either form of non-inclusion. Siblings are root-to-leaf. Tests use mocked hash responses for one real native-exported table inclusion, not proof of target-runtime execution. The upstream fixture is `proofs/pinned-state-row/fixture/before.*`; its 14 siblings were decoded from that native fixture. Cross-runtime proofs, independently exported native absence, actual gas receipts, full Move balance/recipient semantics, security review, and production runtime compatibility are not yet qualified.

Runtime upgrades can change precompile behavior. A successful historical `eth_call` does not bind future execution.
