<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Historical minimal AMM Groth16 verification

This records the completed local diagnostic from #255 and #261. A signed
publisher staged the initial CLMM publication on a chain-4 lab fixture. A
distinct signed caller exercised tick math and wrote its own resource. Native
full/sparse replay and the RV64 guest agreed on the complete outputs, both
ordered roots and the independent observation. This was not an accepted
parent or evidence of production admission, custody, or issuance.

| Source or artifact | Pinned identity |
| --- | --- |
| Guest source | `9b5f01085a23f50e2e59227acea8f3ccb77ea1b0` |
| Guest ELF SHA-256 | `faf62b1fa22b897f2a2e5453064d0f1bb51d60b4deee622d92dbfd15cf70c837` |
| Proof host source | `2ead8dae486477dd3157d3624cdfb8594428259e` |
| Program verification key | `0x001319f86c7f1ab259c26e7fc7406c6f9476467c1541abd4ee1e24c1a5d01efd` |
| Solidity proof (356 bytes), SHA-256 | `0560a30b3c9ee4ced5e03a8b45241b1c2dc8780dc2688caeee9fdaca04dcb841` |
| Public values (88,230 bytes), SHA-256 | `fe89a5d7a3263607f5d0e7b16dd463dcb95c999b5b14e787d7d32604660bc0e7` |
| SDK proof container, SHA-256 | `89740dc0ee91a3adbf1258a7cec45367877395dc0b03da5e6a401a4896195c71` |

The proof host's SDK check accepted the proof and rejected mutations. A
separate verifier-only build at `f9e18d1` then verified it offline, rejecting
both altered public bytes and an altered proof. Its retained log SHA-256 is
`0da7064f9a0babfdecf6e9e88c8b45131ef5e001d9fa3c6656e7dbbc01263e0b`.
The stock Solidity verifier accepted the proof in a local Foundry EVM and
rejected both mutations with exact `ProofInvalid()` revert data. Retained
Forge log SHA-256:
`69b0f3034987675657f05a5cf30c6fc3672c267ad220d7247c7dd50242278851`.
[#264](https://github.com/junhoyeo/ranvier/pull/264) landed the local verifier
controls; they need separately supplied retained vectors to run the positive
case. The SP1 warning `Using insecure random number generator` remains part of
the recorded qualification limits.

The later [private verifier check](https://github.com/junhoyeo/ranvier/pull/255#issuecomment-7455928459)
used a block-pinned `eth_call`. The adapted verifier accepted the genuine
proof, and both altered inputs returned `ProofInvalid()`. Offline GRANDPA
verification authenticated the Substrate block 512 header and its Ethereum
digest mapping (mapping report SHA-256
`cd76aab2ed76adda132ee490976f33e05361f2f8d7b0978e88cbdcb5279097cf`). The code query and execution are
trusted-local RPC observations, not independently proved EVM state or
execution, and no transaction receipt was produced.

Hashes identify retained local artifacts. This note does not publish the proof,
signed transactions, witness, or private chain data. It does not qualify a
settlement transition or authorize a new proof or node action.
