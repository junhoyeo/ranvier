// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {SP1Verifier} from "../upstream/src/v6.1.0/SP1VerifierGroth16.sol";

interface VmRecursiveProof {
    function readFileBinary(string calldata path) external view returns (bytes memory);
}

/// @notice Locks the real one-child recursive Groth16 proof produced for #326.
/// A separate fixture/test must be added for the eventual two-child settlement proof.
contract RecursiveGroth16LocalTest {
    VmRecursiveProof constant vm = VmRecursiveProof(address(uint160(uint256(keccak256("hevm cheat code")))));

    // aggregate_machine_vk_bytes32 from native-bind-aggregate-1/metadata.txt.
    bytes32 constant BIND_AGGREGATE_VK = 0x00527aca2411687f28f042d9968568258454f9d914b2a5e72f9a79983d55560f;
    bytes32 constant BIND_PUBLIC_VALUES_SHA256 = 0xe32e280057f6bb0c78c4d3efc78f8ad7c8942c18574618c449f3580636a9e154;
    bytes32 constant BIND_PROOF_SHA256 = 0x19af69c356379a847c824e0549b60514ee4f059d86a4163f656336b25b144bba;

    function testRecursive326OneChildBindProofAndMutations() public {
        bytes memory publicValues = vm.readFileBinary("./test/vectors/recursive-326-bind.public");
        bytes memory proof = vm.readFileBinary("./test/vectors/recursive-326-bind.proof");
        require(publicValues.length == 1041, "bind public length");
        require(proof.length == 356, "bind proof length");
        require(sha256(publicValues) == BIND_PUBLIC_VALUES_SHA256, "bind public hash");
        require(sha256(proof) == BIND_PROOF_SHA256, "bind proof hash");

        SP1Verifier verifier = new SP1Verifier();
        verifier.verifyProof(BIND_AGGREGATE_VK, publicValues, proof);

        publicValues[0] = bytes1(uint8(publicValues[0]) ^ 1);
        _requireRejected(verifier, BIND_AGGREGATE_VK, publicValues, proof, "altered public accepted");
        publicValues[0] = bytes1(uint8(publicValues[0]) ^ 1);

        proof[proof.length - 1] = bytes1(uint8(proof[proof.length - 1]) ^ 1);
        _requireRejected(verifier, BIND_AGGREGATE_VK, publicValues, proof, "altered proof accepted");
        proof[proof.length - 1] = bytes1(uint8(proof[proof.length - 1]) ^ 1);

        _requireRejected(verifier, BIND_AGGREGATE_VK ^ bytes32(uint256(1)), publicValues, proof, "altered key accepted");
    }

    function _requireRejected(
        SP1Verifier verifier,
        bytes32 vk,
        bytes memory publicValues,
        bytes memory proof,
        string memory message
    ) private view {
        (bool accepted,) = address(verifier)
            .staticcall(abi.encodeWithSignature("verifyProof(bytes32,bytes,bytes)", vk, publicValues, proof));
        require(!accepted, message);
    }
}
