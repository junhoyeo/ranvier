// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {SP1Verifier as Stock} from "../upstream/src/v6.1.0/SP1VerifierGroth16.sol";
import {SP1Verifier as Adapted} from "../upstream/src/v6.1.0-498/SP1VerifierGroth16.sol";

interface VmAmmGroth16 {
    function readFileBinary(string calldata path) external view returns (bytes memory);
    function etch(address target, bytes calldata code) external;
}

// TEST ONLY: forward Frontier's ECADD address to the standard EVM precompile.
contract EcAddForwarder {
    fallback() external {
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := staticcall(gas(), 6, 0, calldatasize(), 0, 64)
            if iszero(ok) { revert(0, 0) }
            return(0, 64)
        }
    }
}

/// Bytecode-level EVM control only; this does not run a Subtensor 498 runtime.
contract AmmGroth16EvmTest {
    VmAmmGroth16 constant vm = VmAmmGroth16(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 constant VK = 0x001319f86c7f1ab259c26e7fc7406c6f9476467c1541abd4ee1e24c1a5d01efd;
    bytes publicValues;
    bytes proof;

    function setUp() public {
        publicValues = vm.readFileBinary("./test/vectors/amm-225.public");
        proof = vm.readFileBinary("./test/vectors/amm-225.proof");
        require(publicValues.length == 88230 && sha256(publicValues) == 0xfe89a5d7a3263607f5d0e7b16dd463dcb95c999b5b14e787d7d32604660bc0e7, "public pin");
        require(proof.length == 356 && sha256(proof) == 0x0560a30b3c9ee4ced5e03a8b45241b1c2dc8780dc2688caeee9fdaca04dcb841, "proof pin");
    }

    function testStockProofAndMutations() public {
        checkProof(address(new Stock()));
    }

    function testAdaptedProofAndMutations() public {
        vm.etch(address(9), address(new EcAddForwarder()).code);
        // (1, 2) + infinity = (1, 2); test real return bytes and length.
        (bool ok, bytes memory result) = address(9).staticcall(abi.encode(uint256(1), uint256(2), uint256(0), uint256(0)));
        require(ok && keccak256(result) == keccak256(abi.encode(uint256(1), uint256(2))), "ECADD identity");
        // Invalid point must fail, not silently return an empty-account success.
        (ok,) = address(9).staticcall{gas: 100000}(abi.encode(uint256(1), uint256(3), uint256(0), uint256(0)));
        require(!ok, "ECADD invalid point accepted");
        checkProof(address(new Adapted()));
    }

    function checkProof(address verifier) internal {
        bytes memory callData = abi.encodeWithSignature("verifyProof(bytes32,bytes,bytes)", VK, publicValues, proof);
        (bool ok,) = verifier.staticcall(callData);
        require(ok, "valid proof rejected");
        publicValues[0] ^= 0x01;
        bytes memory reason;
        (ok, reason) = verifier.staticcall{gas: 3000000}(
            abi.encodeWithSignature("verifyProof(bytes32,bytes,bytes)", VK, publicValues, proof)
        );
        require(!ok && keccak256(reason) == keccak256(abi.encodeWithSignature("ProofInvalid()")), "public mutation did not return ProofInvalid");
        publicValues[0] ^= 0x01;
        proof[proof.length - 1] ^= 0x01;
        (ok, reason) = verifier.staticcall{gas: 3000000}(
            abi.encodeWithSignature("verifyProof(bytes32,bytes,bytes)", VK, publicValues, proof)
        );
        require(!ok && keccak256(reason) == keccak256(abi.encodeWithSignature("ProofInvalid()")), "proof mutation did not return ProofInvalid");
    }
}
