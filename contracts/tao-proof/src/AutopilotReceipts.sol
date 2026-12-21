// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.20;

import {ISP1Verifier} from "./ISP1Verifier.sol";

/// A non-custodial lab registry of policy checks. The operator attests the
/// native execution digest. The proof covers the public arithmetic, not Move VM
/// execution, asset backing, transaction signatures, or a Subtensor state root.
contract AutopilotReceipts {
    ISP1Verifier public immutable verifier;
    bytes32 public immutable programKey;
    address public immutable publisher;
    mapping(bytes32 => bytes32) public commitments;

    event PolicyRecorded(bytes32 indexed evidenceDigest, bytes32 publicValuesHash);
    error InvalidReceipt();
    error AlreadyRecorded();

    constructor(address verifier_, bytes32 programKey_) {
        if (block.chainid != 31337 || verifier_.code.length == 0 || programKey_ == 0) revert InvalidReceipt();
        verifier = ISP1Verifier(verifier_);
        programKey = programKey_;
        publisher = msg.sender;
    }

    function record(bytes calldata publicValues, bytes calldata proof) external {
        if (msg.sender != publisher || publicValues.length != 152) revert InvalidReceipt();
        bytes32 evidenceDigest = bytes32(publicValues[:32]);
        if (evidenceDigest == 0) revert InvalidReceipt();
        if (commitments[evidenceDigest] != 0) revert AlreadyRecorded();
        verifier.verifyProof(programKey, publicValues, proof);
        bytes32 commitment = sha256(publicValues);
        commitments[evidenceDigest] = commitment;
        emit PolicyRecorded(evidenceDigest, commitment);
    }
}
