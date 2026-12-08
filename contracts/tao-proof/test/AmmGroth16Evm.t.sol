// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {SP1Verifier as Stock} from "../upstream/src/v6.1.0/SP1VerifierGroth16.sol";

interface VmAmmGroth16 {
    function exists(string calldata path) external view returns (bool);
    function readFileBinary(string calldata path) external view returns (bytes memory);
    function skip(bool skipTest, string calldata reason) external;
}

/// Bytecode-level EVM control only; this does not run a Subtensor 498 runtime.
contract AmmGroth16EvmTest {
    VmAmmGroth16 constant vm = VmAmmGroth16(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 constant VK = 0x001319f86c7f1ab259c26e7fc7406c6f9476467c1541abd4ee1e24c1a5d01efd;
    bytes publicValues;
    bytes proof;

    function testStockProofAndMutations() public {
        string memory publicPath = "./test/vectors/amm-225.public";
        string memory proofPath = "./test/vectors/amm-225.proof";
        bool hasPublic = vm.exists(publicPath);
        bool hasProof = vm.exists(proofPath);
        vm.skip(!hasPublic && !hasProof, "local AMM proof artifacts not installed");
        require(hasPublic && hasProof, "incomplete local AMM proof artifacts");
        publicValues = vm.readFileBinary(publicPath);
        proof = vm.readFileBinary(proofPath);
        require(
            publicValues.length == 88230
                && sha256(publicValues) == 0xfe89a5d7a3263607f5d0e7b16dd463dcb95c999b5b14e787d7d32604660bc0e7,
            "public pin"
        );
        require(
            proof.length == 356 && sha256(proof) == 0x0560a30b3c9ee4ced5e03a8b45241b1c2dc8780dc2688caeee9fdaca04dcb841,
            "proof pin"
        );
        checkProof(address(new Stock()));
    }

    function checkProof(address verifier) internal {
        bytes memory callData = abi.encodeWithSignature("verifyProof(bytes32,bytes,bytes)", VK, publicValues, proof);
        (bool ok,) = verifier.staticcall{gas: 3000000}(callData);
        require(ok, "valid proof rejected");
        publicValues[0] ^= 0x01;
        bytes memory reason;
        (ok, reason) = verifier.staticcall{gas: 3000000}(
            abi.encodeWithSignature("verifyProof(bytes32,bytes,bytes)", VK, publicValues, proof)
        );
        require(
            !ok && keccak256(reason) == keccak256(abi.encodeWithSignature("ProofInvalid()")),
            "public mutation did not return ProofInvalid"
        );
        publicValues[0] ^= 0x01;
        proof[proof.length - 1] ^= 0x01;
        (ok, reason) = verifier.staticcall{gas: 3000000}(
            abi.encodeWithSignature("verifyProof(bytes32,bytes,bytes)", VK, publicValues, proof)
        );
        require(
            !ok && keccak256(reason) == keccak256(abi.encodeWithSignature("ProofInvalid()")),
            "proof mutation did not return ProofInvalid"
        );
    }
}
