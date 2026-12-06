// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

/// Checks the canonical ABI of the fixed six-opening escape witness in calldata
/// before abi.decode copies any dynamic row or proof into memory.
library WitnessBoundsV3 {
    error InvalidWitness();

    function word(bytes calldata b, uint256 at) private pure returns (uint256 x) {
        if (at > b.length || b.length - at < 32) revert InvalidWitness();
        assembly ("memory-safe") { x := calldataload(add(b.offset, at)) }
    }

    function bytesEnd(bytes calldata b, uint256 start, uint256 maxValue) private pure returns (uint256 end) {
        uint256 n = word(b, start);
        if (n > maxValue) revert InvalidWitness();
        uint256 data = start + 32;
        uint256 padded = (n + 31) & ~uint256(31);
        if (data > b.length || padded > b.length - data) revert InvalidWitness();
        end = data + padded;
        for (uint256 i = data + n; i < end; ++i) if (b[i] != 0) revert InvalidWitness();
    }

    function proofEnd(bytes calldata b, uint256 start, uint256 maxSiblings) private pure returns (uint256 end) {
        if (word(b, start) > 1 || word(b, start + 96) != 128) revert InvalidWitness();
        uint256 n = word(b, start + 128);
        if (n > maxSiblings) revert InvalidWitness();
        uint256 data = start + 160;
        if (data > b.length || n * 32 > b.length - data) revert InvalidWitness();
        end = data + n * 32;
    }

    function rowEnd(bytes calldata b, uint256 start, uint256 maxValue, uint256 maxSiblings)
        private pure returns (uint256 end)
    {
        if (word(b, start) > 1 || word(b, start + 32) != 96) revert InvalidWitness();
        uint256 afterValue = bytesEnd(b, start + 96, maxValue);
        if (word(b, start + 64) != afterValue - start) revert InvalidWitness();
        return proofEnd(b, afterValue, maxSiblings);
    }

    /// The format is exactly five fixed balance rows and one recipient proof.
    function check(bytes calldata b, uint256 maxRows, uint256 maxValue, uint256 maxSiblings) internal pure {
        if (maxRows < 6 || word(b, 0) != 96) revert InvalidWitness();
        uint256 balance = 96;
        uint256 next = balance + 160;
        for (uint256 i; i < 5; ++i) {
            if (word(b, balance + i * 32) != next - balance) revert InvalidWitness();
            next = rowEnd(b, next, maxValue, maxSiblings);
        }
        if (word(b, 32) != next) revert InvalidWitness();
        next = bytesEnd(b, next, maxValue);
        if (word(b, 64) != next) revert InvalidWitness();
        if (proofEnd(b, next, maxSiblings) != b.length) revert InvalidWitness();
    }
}
