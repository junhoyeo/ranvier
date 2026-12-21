// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {ISP1Verifier} from "./ISP1Verifier.sol";

/// @notice Private Subtensor spec-498 proof bulletin. No value, deposits, or claims.
/// @dev A record only identifies a verified lab statement. No accepted predecessor
/// or rollup head is implied. Identical receipts cannot be posted twice.
contract AutopilotNativeReceipts {
    bytes32 public constant POLICY = 0x00d4ec2fc1f2f6ced747e63944892dbc782cd62a8dea6e9e0f3c4062c27cf31d;
    bytes32 public constant EXECUTION = 0x00f8d064e9ea00246f46cb053e8a662eb640c71d23a083f734edd7a74d234ee8;
    ISP1Verifier public immutable verifier;
    mapping(bytes32 => bytes32) public statements;

    event Verified(bytes32 indexed programKey, bytes32 indexed id, bytes32 indexed digest);
    error InvalidReceipt();

    constructor(address verifier_) {
        if (block.chainid != 42 || verifier_.code.length == 0) revert InvalidReceipt();
        verifier = ISP1Verifier(verifier_);
    }

    function record(bytes32 key, bytes calldata values, bytes calldata seal) external {
        bytes32 id;
        if (key == POLICY && values.length == 152) {
            id = bytes32(values[:32]); // domain-separated policy evidence commitment
        } else if (key == EXECUTION && values.length == 282 && bytes6(values[:6]) == 0x525641450104) {
            id = bytes32(values[78:110]); // signed transaction SHA-256
        } else {
            revert InvalidReceipt();
        }
        if (id == bytes32(0) || statements[id] != bytes32(0)) revert InvalidReceipt();
        verifier.verifyProof(key, values, seal);
        bytes32 digest = sha256(values);
        statements[id] = digest;
        emit Verified(key, id, digest);
    }
}
