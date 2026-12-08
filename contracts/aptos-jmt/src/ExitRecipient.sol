// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.30;

import {AptosSparseMerkle as JMT} from "./AptosSparseMerkle.sol";

/// @notice Experimental recipient proof only. Not an exit or payout authorization.
/// @dev Requires the frozen root and the 0xa11ce genesis module to be authenticated
/// by the calling protocol. Runtime SHA3 and upstream proof qualification are pending.
library ExitRecipient {
    error InvalidRecipient();

    /// Physical StateKey::AccessPath for the fixed, non-generic resource.
    function key(bytes32 owner) internal pure returns (bytes memory) {
        return abi.encodePacked(
            hex"00",
            owner,
            hex"3f01",
            bytes32(uint256(0xa11ce)),
            hex"0e",
            "exit_recipient",
            hex"0d",
            "ExitRecipient",
            hex"00"
        );
    }

    function prove(bytes32 root, bytes32 owner, bytes memory persisted, JMT.Proof memory proof)
        internal
        view
        returns (bytes32 recipient)
    {
        JMT.verify(root, key(owner), true, persisted, proof);
        (uint256 offset, uint256 length) = JMT.dataBounds(persisted);
        // The resource has one vector<u8>; 0x20 is its only canonical length.
        if (length != 33 || persisted[offset] != 0x20) revert InvalidRecipient();
        assembly { recipient := mload(add(add(persisted, 33), offset)) }
        if (recipient == bytes32(0)) revert InvalidRecipient();
    }
}
