# Pinned upstream SP1 Groth16 verifier

Byte-identical copies of the upstream files pinned by
`qualification/sp1-groth16/fetch_inputs.py`, from the `sp1-contracts` commit
`d3629729c3216eb51bd4859d027a8eb729399fa4` and the `sp1-project-template`
commit `d1b0924587efd7f4b6c2737d6fdd8282da71d08a` fixture. The vendoring test
in `test/UpstreamPins.t.sol` checks the exact SHA-256 digests below, so any
local edit fails the suite. All files are MIT-licensed upstream code; see
`THIRD_PARTY_NOTICES.md` in the repository root.

| File | SHA-256 |
| --- | --- |
| `src/ISP1Verifier.sol` | `9e918032a5aa799c1319b14b013154d6a40ca6e5f2267c9f540560abd7fd7689` |
| `src/v6.0.0/Groth16Verifier.sol` | `6b3a34fe9db65b80d54283a98870c083c481e81c89a9cfc665d6477063dc7008` |
| `src/v6.0.0/SP1VerifierGroth16.sol` | `b02203b0252294db5981ad5b38cb217c39562c971d7b6e428eb535bfc6862e91` |
| `../test/vectors/upstream-groth16-fixture.json` | `ee35af16543ee044e6a9600251cc0767ebc268d2bd7530b82fbdb2dbca4de799` |

The standard verifier is used for the local Foundry EVM. The isolated Subtensor
spec 498 target uses a one-constant variant of `Groth16Verifier.sol`
(`PRECOMPILE_ADD` `0x06` -> `0x09`); see `qualification/sp1-groth16` for that
qualified port. This directory is input to the genuine-proof negative control
in `test/TaoProofSettlement.t.sol`; it is not a Ranvier artifact and confers no
settlement authority.
