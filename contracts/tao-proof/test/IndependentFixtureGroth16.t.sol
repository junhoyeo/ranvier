// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {SP1Verifier as Stock} from "../upstream/src/v6.1.0/SP1VerifierGroth16.sol";

interface VmIndependentFixture {
    function envOr(string calldata name, string calldata defaultValue) external view returns (string memory);
    function parseJsonBytes32(string calldata json, string calldata key) external pure returns (bytes32);
    function parseJsonBytes(string calldata json, string calldata key) external pure returns (bytes memory);
    function skip(bool skipTest) external;
}

/// Stock EVM verifier check only, not a finality, extraction, or submission check.
contract IndependentFixtureGroth16Test {
    VmIndependentFixture constant vm = VmIndependentFixture(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 constant AMM_VK = 0x001319f86c7f1ab259c26e7fc7406c6f9476467c1541abd4ee1e24c1a5d01efd;
    bytes32 constant A_VK = 0x0049217850c384bce9fde89786b6f1aec356118f5c641f3a05b7191cb89f4f17;

    function testAmmRegressionAndMutations() public {
        string memory fixture = vm.envOr("RANVIER_FORGE_AMM_FIXTURE_JSON", string(""));
        if (bytes(fixture).length == 0) { vm.skip(true); return; }
        _check(fixture, AMM_VK, 88230,
            0xfe89a5d7a3263607f5d0e7b16dd463dcb95c999b5b14e787d7d32604660bc0e7,
            0x0560a30b3c9ee4ced5e03a8b45241b1c2dc8780dc2688caeee9fdaca04dcb841);
    }

    function testAProofAndMutations() public {
        string memory fixture = vm.envOr("RANVIER_FORGE_A_FIXTURE_JSON", string(""));
        if (bytes(fixture).length == 0) { vm.skip(true); return; }
        // These hashes check fixture consistency only, not provenance. The
        // caller must bind both files to independent verification snapshots.
        _check(fixture, A_VK, 873, vm.parseJsonBytes32(fixture, ".publicSha256"),
            vm.parseJsonBytes32(fixture, ".proofSha256"));
    }

    function _check(string memory fixture, bytes32 expectedVkey, uint256 expectedLength,
        bytes32 expectedPublicHash, bytes32 expectedProofHash) internal {
        bytes32 vkey = vm.parseJsonBytes32(fixture, ".vkey");
        bytes memory values = vm.parseJsonBytes(fixture, ".publicValues");
        bytes memory proof = vm.parseJsonBytes(fixture, ".proof");
        require(vkey == expectedVkey, "wrong vkey");
        require(values.length == expectedLength && sha256(values) == expectedPublicHash, "public mismatch");
        require(proof.length == 356 && bytes4(proof) == 0x4388a21c && sha256(proof) == expectedProofHash,
            "proof mismatch");
        address verifier = address(new Stock());
        (bool ok,) = verifier.staticcall{gas: 3000000}(
            abi.encodeWithSignature("verifyProof(bytes32,bytes,bytes)", vkey, values, proof));
        require(ok, "valid proof rejected");
        values[0] ^= 0x01;
        bytes memory reason;
        (ok, reason) = verifier.staticcall{gas: 3000000}(
            abi.encodeWithSignature("verifyProof(bytes32,bytes,bytes)", vkey, values, proof));
        require(!ok && keccak256(reason) == keccak256(abi.encodeWithSignature("ProofInvalid()")),
            "public mutation did not return ProofInvalid");
        values[0] ^= 0x01;
        proof[proof.length - 1] ^= 0x01;
        (ok, reason) = verifier.staticcall{gas: 3000000}(
            abi.encodeWithSignature("verifyProof(bytes32,bytes,bytes)", vkey, values, proof));
        require(!ok && keccak256(reason) == keccak256(abi.encodeWithSignature("ProofInvalid()")),
            "proof mutation did not return ProofInvalid");
    }
}
