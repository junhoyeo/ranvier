// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.28;

/// Unqualified integration primitive. It does not accept a head or verify a proof.
/// A concrete vault must pin a reviewed digest implementation and domain, validate
/// the envelope in its guest, and bind every field below into proof public values.
/// This abstract component is not independently deployable or funded custody.
abstract contract ReplayPublication {
    struct Publication {
        bytes32 commitment;
        bytes32 predecessor;
        uint256 height;
        uint256 timestamp;
        uint256 envelopeLength;
        uint64 epoch;
        uint8 mode;
        bool exists;
    }

    uint256 private nextPublication;
    mapping(uint256 => Publication) private publications;

    event ReplayEnvelope(uint256 indexed id, bytes envelope);

    error InvalidReplayEnvelope();
    error UnknownPublication();

    /// The final implementation must be fixed in the vault and identical to the
    /// qualified guest. This is not a caller-selectable digest or scheme.
    function _replayCommitment(bytes calldata envelope) internal pure virtual returns (bytes32);

    /// Called only by the integrating contract. The limit must be immutable or
    /// otherwise pinned by that contract's execution policy.
    function _publishReplay(bytes calldata envelope, uint256 limit, bytes32 predecessor, uint64 epoch, uint8 mode)
        internal
        returns (uint256 id)
    {
        if (envelope.length == 0 || envelope.length > limit) revert InvalidReplayEnvelope();
        bytes32 commitment = _replayCommitment(envelope);
        id = nextPublication++;
        publications[id] = Publication({
            commitment: commitment,
            predecessor: predecessor,
            height: block.number,
            timestamp: block.timestamp,
            envelopeLength: envelope.length,
            epoch: epoch,
            mode: mode,
            exists: true
        });
        emit ReplayEnvelope(id, envelope);
    }

    function _replayPublication(uint256 id) internal view returns (Publication memory publication) {
        publication = publications[id];
        if (!publication.exists) revert UnknownPublication();
    }
}
