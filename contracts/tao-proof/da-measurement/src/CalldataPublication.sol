// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

/// @dev Measurement control only; not connected to settlement and not an availability guarantee.
contract CalldataPublication {
    event Published(bytes32 indexed digest, uint256 length);

    function publishKeccak(bytes calldata batch) external {
        emit Published(keccak256(batch), batch.length);
    }

    function publishSha256(bytes calldata batch) external {
        emit Published(sha256(batch), batch.length);
    }
}
