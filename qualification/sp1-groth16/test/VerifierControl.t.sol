// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.20;

import {SP1Verifier} from "../inputs/src/v6.0.0/SP1VerifierGroth16.sol";
import {Verifier} from "../inputs/src/v6.0.0/Groth16Verifier.sol";

interface FixtureReader {
    function readFile(string calldata path) external view returns (string memory);
    function parseJsonBytes(string calldata data, string calldata key) external pure returns (bytes memory);
    function parseJsonBytes32(string calldata data, string calldata key) external pure returns (bytes32);
}

contract VerifierControlTest {
    FixtureReader constant reader = FixtureReader(address(uint160(uint256(keccak256("hevm cheat code")))));
    SP1Verifier verifier;
    bytes32 vkey;
    bytes publicValues;
    bytes proof;

    function setUp() public {
        string memory fixture = reader.readFile("inputs/groth16-fixture.json");
        vkey = reader.parseJsonBytes32(fixture, ".vkey");
        publicValues = reader.parseJsonBytes(fixture, ".publicValues");
        proof = reader.parseJsonBytes(fixture, ".proof");
        verifier = new SP1Verifier();
    }

    function testUpstreamProof() public view {
        verifier.verifyProof(vkey, publicValues, proof);
    }

    function testDifferentPublicValues() public view {
        bytes memory changed = publicValues;
        changed[changed.length - 1] ^= 0x01;
        requireInvalidProof(vkey, changed);
    }

    function testDifferentProgramKey() public view {
        requireInvalidProof(vkey ^ bytes32(uint256(1)), publicValues);
    }

    function requireInvalidProof(bytes32 key, bytes memory values) internal view {
        try verifier.verifyProof(key, values, proof) {
            revert("accepted mismatched input");
        } catch (bytes memory reason) {
            require(keccak256(reason) == keccak256(abi.encodeWithSelector(Verifier.ProofInvalid.selector)));
        }
    }
}
