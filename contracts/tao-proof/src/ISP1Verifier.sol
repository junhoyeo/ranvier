// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// Minimal interface of the pinned upstream SP1 Groth16 verifier, commit
/// d3629729c3216eb51bd4859d027a8eb729399fa4 `contracts/src/v6.0.0`
/// (`SP1VerifierGroth16.sol` / `Groth16Verifier.sol`), already qualified on the
/// isolated Subtensor spec 498 runtime in `qualification/sp1-groth16`.
///
/// Upstream semantics: on success the call returns silently; on any mismatch
/// of program key or public values it reverts `ProofInvalid()`. A deployment
/// must pin the exact verifier code identity (see TaoProofSettlement); an
/// address alone is never authority.
interface ISP1Verifier {
    function verifyProof(bytes32 vkey, bytes calldata publicValues, bytes calldata proof) external view;
}
