// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.28;

/// Proposed v1 commitment codec, not a proof verifier or settlement contract.
library DAEnvelopeCommitment {
    error EnvelopeTooLong();

    /// Keccak-256(domain || 0x00 || u64be(length) || envelope).
    function digest(bytes calldata envelope) internal pure returns (bytes32) {
        if (envelope.length > type(uint64).max) revert EnvelopeTooLong();
        return keccak256(abi.encodePacked("ranvier/da-envelope/v1", bytes1(0), uint64(envelope.length), envelope));
    }
}
