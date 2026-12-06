<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Local AMM proof verifier control

This control runs the stock SP1 v6.1.0 verifier on a local Foundry EVM. It is not a chain 498 test. The test needs the existing #255 proof and public bytes copied to `test/vectors/amm-225.proof` and `test/vectors/amm-225.public`; the test checks their lengths and SHA-256 digests. No proof is generated.

An earlier preliminary run of commit `817ad821d0946faf25ed893780f09dbffeb25254` accepted the stock proof and rejected both mutations, but checked only that each mutation reverted, not the revert data. The same run could not test the adapted verifier: Foundry 1.5.1 rejected `vm.etch` at its reserved Blake2F precompile address 0x09 before the vector check. Its log is retained at `/Users/junhoyeo/ranvier-worktrees/evidence-issue-225/forge-amm-817ad821-20261206.log` (SHA-256 `b16898b37072d4dbd5f0d48a321869af1e05dd7d8ab2515a18cd479496a0287b`). The current stock test requires the exact `ProofInvalid()` revert data, so a failure from out-of-gas or another cause is not treated as proof rejection.

The checked-in stock and 498-adapted v6.1.0 Groth16 verifier sources have equal length and differ at exactly one byte: `PRECOMPILE_ADD` changes from `0x06` to `0x09`. The wrapper sources are identical. `UpstreamPins.t.sol` independently checks the source difference and hashes. This source comparison does not establish execution on 498. Testing the adapted verifier is deferred to the actual chain 498 runtime.
