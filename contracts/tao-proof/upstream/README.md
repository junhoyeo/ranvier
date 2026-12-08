# Pinned upstream SP1 Groth16 verifier

Byte-identical copies of the upstream files pinned by
`qualification/sp1-groth16/fetch_inputs.py`, from the `sp1-contracts` commit
`d3629729c3216eb51bd4859d027a8eb729399fa4` and the `sp1-project-template`
commit `d1b0924587efd7f4b6c2797d6fdd8282da71d088` fixture. The vendoring test
in `test/UpstreamPins.t.sol` checks the exact SHA-256 digests below, so any
local edit fails the suite. All files are MIT-licensed upstream code; see
`THIRD_PARTY_NOTICES.md` in the repository root.

| File | SHA-256 |
| --- | --- |
| `src/ISP1Verifier.sol` | `9e918032a5aa799c1319b14b013154d6a40ca6e5f2267c9f540560abd7fd7689` |
| `src/v6.0.0/Groth16Verifier.sol` | `6b3a34fe9db65b80d54283a98870c083c481e81c89a9cfc665d6477063dc7008` |
| `src/v6.0.0/SP1VerifierGroth16.sol` | `b02203b0252294db5981ad5b38cb217c39562c971d7b6e428eb535bfc6862e91` |
| `../test/vectors/upstream-groth16-fixture.json` | `ee35af16543ee044e6a9600251cc0767ebc268d2bd7530b82fbdb2dbca4de799` |

The same upstream commit also provides the v6.1.0 verifier. These files are
likewise checked by `UpstreamPins.t.sol`:

| File | SHA-256 |
| --- | --- |
| `src/v6.1.0/Groth16Verifier.sol` | `01ab92508b9d56556ee247c7cb6b2ebd9c17835a4618896462b2a3a8708a50bf` |
| `src/v6.1.0/SP1VerifierGroth16.sol` | `48e1db5baca3b102242ebd88280b3689a088076688146cd0d98876f5dacb76d0` |

A source digest pins the sources, not the deployed runtime: the v6.1
wrapper's runtime codehash is pipeline-specific. Under this package's
committed pipeline (solc 0.8.30, Paris, `via_ir = true`, optimizer 200 runs)
it is `0x6479470b833ac335e2ea06600fd6734f01a8f14d9dd780cd3a8ecd716c45f703`,
pinned by `VersionControl.t.sol` and deployed with its identity checked on
the private 498 chain; without the optimizer the same sources give
`0x27b3d6e3988a70b75b669589bc0b56816ca89fd9a6a86c71991b204bbc822ad5`, and
under the legacy pipeline
`0xc9f81481555174516efd6ccdebed19296ec74c3c9b6f21b4e4989fe9fa9def0c`. No
runtime is a proof qualification. See `../SP1-VERSION-CONTROL.md` for the
full hash table and what the recorded captures do and do not authenticate.

The v6.1.0 wrapper's verifier hash equals the SHA-256 of `groth16_vk.bin`
embedded in the `sp1-verifier` 6.10.0 crate. This identifies the matching
outer verifier, not a positive v6.1.0 proof or a deployed target verifier. See
[`../test/VersionControl.t.sol`](../test/VersionControl.t.sol) and
[`../SP1-VERSION-CONTROL.md`](../SP1-VERSION-CONTROL.md).

The `v6.1.0-498` sources retain the upstream MIT license. The wrapper is
byte-identical to v6.1.0; the Groth16 source differs only in the ADD address
(`0x06` to `0x09`). `UpstreamPinsTest` checks both digests and the one-byte
difference. See `../SP1-VERSION-CONTROL.md` for the vault runtime pin.

The standard verifier is used for the local Foundry EVM controls. The isolated Subtensor
spec 498 target uses a one-constant variant of `Groth16Verifier.sol`
(`PRECOMPILE_ADD` `0x06` -> `0x09`); see `qualification/sp1-groth16` for that
qualified port. This directory is input to the genuine-proof negative control
in `test/TaoProofSettlement.t.sol`; it is not a Ranvier artifact and confers no
settlement authority.
