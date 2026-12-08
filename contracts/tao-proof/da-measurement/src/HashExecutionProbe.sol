// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

/// @dev Transient eth_call override only. Gas deltas include compiler-generated work.
contract HashExecutionProbe {
    function keccakProbe(bytes calldata data) external view returns (bytes32 digest, uint256 gasUsed) {
        uint256 start = gasleft();
        digest = keccak256(data);
        gasUsed = start - gasleft();
    }

    function sha256Probe(bytes calldata data) external view returns (bytes32 digest, uint256 gasUsed) {
        uint256 start = gasleft();
        digest = sha256(data);
        gasUsed = start - gasleft();
    }

    function baseline(bytes calldata) external view returns (uint256 gasUsed) {
        uint256 start = gasleft();
        gasUsed = start - gasleft();
    }
}
