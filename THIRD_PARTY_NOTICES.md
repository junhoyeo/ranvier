# Third party notices

Original Ranvier code is licensed under AGPL-3.0-or-later. See LICENSE.
Third-party components retain their own licenses. MIT and Apache-2.0 are
compatible with AGPL-3.0.

The execution backend links against upstream code from the Aptos project. Those
components keep their own license, and the notices below are reproduced for every
copy of this repository.

## aptos-core

- Source: https://github.com/aptos-labs/aptos-core
- Pinned revision: e33e3c1b9e8c4780b488df66fed58ee990de8b16
- License: Apache License, Version 2.0
- License file at the pinned revision: https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/LICENSE

The pinned revision is the Apache-2.0 baseline that predates the upstream license
change. The following crates are used from that revision:

- aptos-vm
- aptos-block-executor
- aptos-types
- aptos-storage-interface
- aptos-crypto
- aptos-logger
- aptos-metrics-core
- move-core-types
- move-vm-runtime
- move-vm-types

The Apache License, Version 2.0 applies to this upstream code. Copyright Aptos
Foundation. Parts of the project are originally copyright Meta Platforms, Inc.

The local TEST profile in `move-profiles/taocoin-local-test` modifies the Move
framework from this same revision. Its patch contains upstream source under
Apache-2.0. The materializer copies the pinned `LICENSE` alongside the packages
and marks modified source files. The Rust package builder uses `aptos-framework`
at the same pin. Neither the Move VM nor Block-STM is forked.

## bcs

- Source: https://github.com/aptos-labs/bcs
- Pinned revision: d31fab9d81748e2594be5cd5cdf845786a30562d
- License: Apache License, Version 2.0

The Binary Canonical Serialization crate is used by the Move VM integration to
encode transaction payloads and module arguments.

## Patched Rust crates

`patches/` holds local copies of these crates. [patches/README.md](patches/README.md)
lists the changed files.

| Directory | Upstream | License |
| --- | --- | --- |
| `aptos-block-executor-verify-once`, `aptos-vm-environment-boundary`, `move-bytecode-verifier`, `move-vm-runtime` | aptos-core at the revision above | Apache-2.0 |
| `bcs` | aptos-labs/bcs at the revision above | Apache-2.0 |
| `ed25519-dalek` | ed25519-dalek 1.0.1 | BSD-3-Clause, [text](patches/ed25519-dalek/LICENSE) |
| `keccak` | keccak 0.1.6, copyright 2018-2022 RustCrypto Developers | Apache-2.0 or MIT |
| `tiny-keccak` | tiny-keccak 2.0.2 | CC0-1.0 |

The Apache License text is in [patches/bcs/LICENSE](patches/bcs/LICENSE).

## SP1 Groth16 verifier contracts

- Source: https://github.com/succinctlabs/sp1-contracts
- Pinned revision: d3629729c3216eb51bd4859d027a8eb729399fa4
- License: MIT, from the SPDX headers. `Groth16Verifier.sol` names Remco Bloemen as its author.

`contracts/tao-proof/upstream` holds the v6.0.0 and v6.1.0 files unchanged. The
`v6.1.0-498` copy changes one precompile address. `contracts/tao-proof/src/ISP1Verifier.sol`
also comes from this source. The test vector `upstream-groth16-fixture.json` comes from
succinctlabs/sp1-project-template at d1b0924587efd7f4b6c2797d6fdd8282da71d088.

## Concentrated liquidity pool

`move-packages/ranvier-clmm` ports FlowX clmm-contracts at
95441b22ca9d5d7420a6e527afcfc1a2639fcc39, which declares MIT in `package.json`. Two test
modules come from Cetus integer-mate, under MIT. The tick math is first-party code; see
[CLEAN-ROOM.md](CLEAN-ROOM.md). Full notices:
[LICENSE-THIRD-PARTY](move-packages/ranvier-clmm/LICENSE-THIRD-PARTY).

## Lending

`move-vendor/aave` copies aave/aptos-aave-v3 at
919362ba93c6291b25a31282b25d3def6e6357b9 under the Apache License, Version 2.0. See its
[README](move-vendor/aave/README.md) for the local changes and its
[LICENSE](move-vendor/aave/LICENSE).

## Patches and test data in `proofs/`

| Component | Where | License |
| --- | --- | --- |
| ring 0.16.20, as a patch | `proofs/signed-transition-check/ring-rv64` | ISC-style and BoringSSL terms, [text](proofs/signed-transition-check/ring-rv64/RING-LICENSE) |
| rand, as a patch | `proofs/signed-transition-check/diagnostic` | MIT, [text](proofs/signed-transition-check/diagnostic/LICENSE-MIT-rand) |
| Wycheproof test cases | `proofs/chain184-settlement-draft/ed25519-parity/fixtures` | Apache-2.0, [text](proofs/chain184-settlement-draft/ed25519-parity/fixtures/WYCHEPROOF-LICENSE.txt) |
| Compiled Aptos framework modules | `proofs/hash-native-bench/fixtures` | Apache-2.0, [text](proofs/hash-native-bench/fixtures/LICENSE-APTOS) |
| Subtensor runtime binary | `qualification/subtensor-grandpa-finality/fixtures/subtensor.wasm` | Apache-2.0 |

## Python dependencies

- cryptography: Apache License, Version 2.0 and BSD 3-Clause
- pytest: MIT License (test environment only)
- bittensor: Apache License, Version 2.0 (optional, for the subnet and the testnet tools)
- py-ecc: MIT License (optional, for the subnet)

## MIT License text

This text applies to the MIT components above, each under its own copyright notice.

    Permission is hereby granted, free of charge, to any
    person obtaining a copy of this software and associated
    documentation files (the "Software"), to deal in the
    Software without restriction, including without
    limitation the rights to use, copy, modify, merge,
    publish, distribute, sublicense, and/or sell copies of
    the Software, and to permit persons to whom the Software
    is furnished to do so, subject to the following
    conditions:

    The above copyright notice and this permission notice
    shall be included in all copies or substantial portions
    of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
    ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
    TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
    PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
    SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
    CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
    OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
    IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
    DEALINGS IN THE SOFTWARE.
