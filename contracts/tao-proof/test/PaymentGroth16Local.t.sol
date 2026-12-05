// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {SP1Verifier} from "../upstream/src/v6.1.0/SP1VerifierGroth16.sol";

interface VmPaymentProof {
    function readFileBinary(string calldata path) external view returns (bytes memory);
}

contract PaymentGroth16LocalTest {
    VmPaymentProof constant vm = VmPaymentProof(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 constant VK = 0x00789e57b7f9f702bd2e25d97ba4be72d48023b08c2a03affd4fb1ccea8129a8;

    function testPaymentProofAndMutations() public {
        bytes memory pv = vm.readFileBinary("./test/vectors/payment-1d71844.public");
        bytes memory proof = vm.readFileBinary("./test/vectors/payment-1d71844.proof");
        require(pv.length == 873, "public length");
        require(sha256(pv) == 0xead41f43550dfb40a795f8f382f69b1359db5041152329633a66e42b41f7558a, "public hash");
        SP1Verifier verifier = new SP1Verifier();
        verifier.verifyProof(VK, pv, proof);
        pv[0] = bytes1(uint8(pv[0]) ^ 1);
        (bool acceptsChangedPublic,) =
            address(verifier).staticcall(abi.encodeWithSignature("verifyProof(bytes32,bytes,bytes)", VK, pv, proof));
        require(!acceptsChangedPublic, "altered public accepted");
        pv[0] = bytes1(uint8(pv[0]) ^ 1);
        proof[proof.length - 1] = bytes1(uint8(proof[proof.length - 1]) ^ 1);
        (bool acceptsChangedProof,) =
            address(verifier).staticcall(abi.encodeWithSignature("verifyProof(bytes32,bytes,bytes)", VK, pv, proof));
        require(!acceptsChangedProof, "altered proof accepted");
    }
}
