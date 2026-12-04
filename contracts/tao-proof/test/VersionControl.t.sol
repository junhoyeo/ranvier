// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {SP1Verifier as V60} from "../upstream/src/v6.0.0/SP1VerifierGroth16.sol";
import {Verifier as Groth16V60} from "../upstream/src/v6.0.0/Groth16Verifier.sol";
import {SP1Verifier as V61} from "../upstream/src/v6.1.0/SP1VerifierGroth16.sol";

interface VmVersionControl {
    function projectRoot() external view returns (string memory);
    function readFile(string calldata) external view returns (string memory);
    function parseJsonBytes(string calldata, string calldata) external pure returns (bytes memory);
    function parseJsonBytes32(string calldata, string calldata) external pure returns (bytes32);
    function expectRevert(bytes4) external;
    function expectRevert(bytes calldata) external;
}

contract VersionControlTest {
    VmVersionControl constant vm = VmVersionControl(address(uint160(uint256(keccak256("hevm cheat code")))));

    function testV60ControlAndV61VersionMismatch() public {
        string memory path = string.concat(vm.projectRoot(), "/test/vectors/upstream-groth16-fixture.json");
        string memory fixture = vm.readFile(path);
        bytes32 key = vm.parseJsonBytes32(fixture, ".vkey");
        bytes memory values = vm.parseJsonBytes(fixture, ".publicValues");
        bytes memory proof = vm.parseJsonBytes(fixture, ".proof");
        V60 v60 = new V60();
        V61 v61 = new V61();
        // This is the SHA-256 of the exact groth16_vk.bin embedded in
        // sp1-verifier 6.10.0, whose SP1_CIRCUIT_VERSION is v6.1.0.
        require(v61.VERIFIER_HASH() == 0x4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696);
        v60.verifyProof(key, values, proof);
        values[0] = bytes1(uint8(values[0]) ^ 1);
        vm.expectRevert(Groth16V60.ProofInvalid.selector);
        v60.verifyProof(key, values, proof);
        values[0] = bytes1(uint8(values[0]) ^ 1);
        vm.expectRevert(Groth16V60.ProofInvalid.selector);
        v60.verifyProof(bytes32(uint256(key) ^ 1), values, proof);
        vm.expectRevert(
            abi.encodeWithSelector(V61.WrongVerifierSelector.selector, bytes4(0x0e78f4db), bytes4(0x4388a21c))
        );
        v61.verifyProof(key, values, proof);
        // Merely replacing the selector cannot turn this into a v6.1 proof.
        proof[0] = 0x43;
        proof[1] = 0x88;
        proof[2] = 0xa2;
        proof[3] = 0x1c;
        vm.expectRevert(V61.InvalidVkRoot.selector);
        v61.verifyProof(key, values, proof);
    }
}
