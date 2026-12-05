// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.30;

import {AptosSparseMerkle} from "../src/AptosSparseMerkle.sol";

/// Qualification harness only. It authorizes no balance, account, or payout.
contract JmtHarness {
    function verify(
        bytes32 root,
        bytes calldata physicalKey,
        bool exists,
        bytes calldata persisted,
        AptosSparseMerkle.Proof calldata proof
    ) external view returns (bool) {
        return AptosSparseMerkle.verify(root, physicalKey, exists, persisted, proof);
    }

    function bounds(bytes calldata persisted) external pure returns (uint256, uint256) {
        return AptosSparseMerkle.dataBounds(persisted);
    }
}
