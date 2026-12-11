// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {SP1Verifier} from "../upstream/src/v6.1.0/SP1VerifierGroth16.sol";

interface VmRecursiveProof {
    function readFileBinary(string calldata path) external view returns (bytes memory);
}

/// @notice Locks real recursive Groth16 proofs produced for #326 and for the
/// #283-#296 immutable candidate.
contract RecursiveGroth16LocalTest {
    VmRecursiveProof constant vm = VmRecursiveProof(address(uint160(uint256(keccak256("hevm cheat code")))));

    // aggregate_machine_vk_bytes32 from native-bind-aggregate-1/metadata.txt.
    bytes32 constant AGGREGATE_VK = 0x00527aca2411687f28f042d9968568258454f9d914b2a5e72f9a79983d55560f;
    bytes32 constant BIND_PUBLIC_VALUES_SHA256 = 0xe32e280057f6bb0c78c4d3efc78f8ad7c8942c18574618c449f3580636a9e154;
    bytes32 constant BIND_PROOF_SHA256 = 0x19af69c356379a847c824e0549b60514ee4f059d86a4163f656336b25b144bba;

    // aggregate_machine_vk_bytes32 from qual/bind-aggregate-1/metadata.txt (#283-#296 candidate).
    bytes32 constant CANDIDATE_AGGREGATE_VK = 0x00e353a860f22c2460a384a917cbd48d291773483b33d84ec248d8ea2437e028;
    bytes32 constant CANDIDATE_BIND_PUBLIC_SHA256 = 0x8c8d67eeb07c946d6b8c567bef89e42a7c35f3fa81f9818e404ddfb5d12120c6;
    bytes32 constant CANDIDATE_BIND_PROOF_SHA256 = 0x7a794214d76bbf61e5148473baa6b1701e59c82ed6e5001cb8f97c9314215c06;

    function testRecursive326OneChildBindProofAndMutations() public {
        bytes memory publicValues = vm.readFileBinary("./test/vectors/recursive-326-bind.public");
        bytes memory proof = vm.readFileBinary("./test/vectors/recursive-326-bind.proof");
        require(publicValues.length == 1041, "bind public length");
        require(proof.length == 356, "bind proof length");
        require(sha256(publicValues) == BIND_PUBLIC_VALUES_SHA256, "bind public hash");
        require(sha256(proof) == BIND_PROOF_SHA256, "bind proof hash");

        SP1Verifier verifier = new SP1Verifier();
        verifier.verifyProof(AGGREGATE_VK, publicValues, proof);

        publicValues[0] = bytes1(uint8(publicValues[0]) ^ 1);
        _requireRejected(verifier, AGGREGATE_VK, publicValues, proof, "altered public accepted");
        publicValues[0] = bytes1(uint8(publicValues[0]) ^ 1);

        proof[proof.length - 1] = bytes1(uint8(proof[proof.length - 1]) ^ 1);
        _requireRejected(verifier, AGGREGATE_VK, publicValues, proof, "altered proof accepted");
        proof[proof.length - 1] = bytes1(uint8(proof[proof.length - 1]) ^ 1);

        _requireRejected(verifier, AGGREGATE_VK ^ bytes32(uint256(1)), publicValues, proof, "altered key accepted");
    }

    /// @notice Locks the real two-child settlement aggregate separately from the bind proof above.
    function testRecursive326TwoChildSettlementProofAndMutations() public {
        bytes memory publicValues = vm.readFileBinary("./test/vectors/recursive-326-two-child-settlement.public");
        bytes memory proof = vm.readFileBinary("./test/vectors/recursive-326-two-child-settlement.proof");
        require(publicValues.length == 1041, "settlement public length");
        require(proof.length == 356, "settlement proof length");
        require(
            sha256(publicValues) == 0x2c6bc322158737a6b82909ea6eff1c78841cca02f472025ca3880a9be9b199d3,
            "settlement public hash"
        );
        require(
            sha256(proof) == 0x78aa88622e240f5169ea9570d9c352569c42caee82c312d6a4b65dcf8fedeb09, "settlement proof hash"
        );

        SP1Verifier verifier = new SP1Verifier();
        verifier.verifyProof(AGGREGATE_VK, publicValues, proof);

        publicValues[0] = bytes1(uint8(publicValues[0]) ^ 1);
        _requireRejected(verifier, AGGREGATE_VK, publicValues, proof, "altered settlement public accepted");
        publicValues[0] = bytes1(uint8(publicValues[0]) ^ 1);

        proof[proof.length - 1] = bytes1(uint8(proof[proof.length - 1]) ^ 1);
        _requireRejected(verifier, AGGREGATE_VK, publicValues, proof, "altered settlement proof accepted");
        proof[proof.length - 1] = bytes1(uint8(proof[proof.length - 1]) ^ 1);

        _requireRejected(
            verifier, AGGREGATE_VK ^ bytes32(uint256(1)), publicValues, proof, "altered settlement key accepted"
        );
    }

    /// @notice Locks the real #283-#296 candidate bind aggregate separately from the #326 proofs above.
    function testRecursive283296OneChildBindProofAndMutations() public {
        bytes memory publicValues = vm.readFileBinary("./test/vectors/recursive-283-296-bind.public");
        bytes memory proof = vm.readFileBinary("./test/vectors/recursive-283-296-bind.proof");
        require(publicValues.length == 1041, "bind public length");
        require(proof.length == 356, "bind proof length");
        require(sha256(publicValues) == CANDIDATE_BIND_PUBLIC_SHA256, "bind public hash");
        require(sha256(proof) == CANDIDATE_BIND_PROOF_SHA256, "bind proof hash");

        SP1Verifier verifier = new SP1Verifier();
        verifier.verifyProof(CANDIDATE_AGGREGATE_VK, publicValues, proof);

        publicValues[0] = bytes1(uint8(publicValues[0]) ^ 1);
        _requireRejected(verifier, CANDIDATE_AGGREGATE_VK, publicValues, proof, "altered public accepted");
        publicValues[0] = bytes1(uint8(publicValues[0]) ^ 1);

        proof[proof.length - 1] = bytes1(uint8(proof[proof.length - 1]) ^ 1);
        _requireRejected(verifier, CANDIDATE_AGGREGATE_VK, publicValues, proof, "altered proof accepted");
        proof[proof.length - 1] = bytes1(uint8(proof[proof.length - 1]) ^ 1);

        _requireRejected(
            verifier, CANDIDATE_AGGREGATE_VK ^ bytes32(uint256(1)), publicValues, proof, "altered key accepted"
        );

        // Cross-key control: the candidate proof must be rejected under the historical #326 key.
        _requireRejected(verifier, AGGREGATE_VK, publicValues, proof, "candidate bind accepted under 326 key");
        // And the historical #326 bind proof must be rejected under the candidate key.
        bytes memory bind326Public = vm.readFileBinary("./test/vectors/recursive-326-bind.public");
        bytes memory bind326Proof = vm.readFileBinary("./test/vectors/recursive-326-bind.proof");
        _requireRejected(
            verifier, CANDIDATE_AGGREGATE_VK, bind326Public, bind326Proof, "326 bind accepted under candidate key"
        );
    }

    /// @notice Locks the real #283-#296 candidate two-child settlement aggregate.
    function testRecursive283296TwoChildSettlementProofAndMutations() public {
        bytes memory publicValues = vm.readFileBinary("./test/vectors/recursive-283-296-two-child-settlement.public");
        bytes memory proof = vm.readFileBinary("./test/vectors/recursive-283-296-two-child-settlement.proof");
        require(publicValues.length == 1041, "settlement public length");
        require(proof.length == 356, "settlement proof length");
        require(
            sha256(publicValues) == 0xd7e523faca3666a29ca6377b9b18625d59144a34f9119790779dbbbc78f9c234,
            "settlement public hash"
        );
        require(
            sha256(proof) == 0x10c4d0369d5cf3f40af7dec8a779c137f3099fb8d411569faca63dffc005f9ec, "settlement proof hash"
        );

        SP1Verifier verifier = new SP1Verifier();
        verifier.verifyProof(CANDIDATE_AGGREGATE_VK, publicValues, proof);

        publicValues[0] = bytes1(uint8(publicValues[0]) ^ 1);
        _requireRejected(verifier, CANDIDATE_AGGREGATE_VK, publicValues, proof, "altered settlement public accepted");
        publicValues[0] = bytes1(uint8(publicValues[0]) ^ 1);

        proof[proof.length - 1] = bytes1(uint8(proof[proof.length - 1]) ^ 1);
        _requireRejected(verifier, CANDIDATE_AGGREGATE_VK, publicValues, proof, "altered settlement proof accepted");
        proof[proof.length - 1] = bytes1(uint8(proof[proof.length - 1]) ^ 1);

        _requireRejected(
            verifier,
            CANDIDATE_AGGREGATE_VK ^ bytes32(uint256(1)),
            publicValues,
            proof,
            "altered settlement key accepted"
        );
        _requireRejected(verifier, AGGREGATE_VK, publicValues, proof, "candidate settlement accepted under 326 key");

        // The bind proof cannot stand in for the settlement statement.
        bytes memory bindProof = vm.readFileBinary("./test/vectors/recursive-283-296-bind.proof");
        _requireRejected(
            verifier, CANDIDATE_AGGREGATE_VK, publicValues, bindProof, "bind proof accepted for settlement"
        );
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
