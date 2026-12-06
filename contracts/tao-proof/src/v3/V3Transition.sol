// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {TaoProofStatement as S} from "../TaoProofStatement.sol";

/// Proposed v3 public-values codec. It does not authenticate fields or verify proofs.
library V3Transition {
    uint256 internal constant ENCODED_LEN = 906;

    struct Transition {
        uint256 chainId;
        address vault;
        address queue;
        bytes32 instance;
        bytes32 executionSpecDigest;
        bytes32 predecessor;
        uint64 height;
        uint64 epoch;
        uint8 mode;
        bytes32 preRoot;
        uint64 preVersion;
        bytes32 postRoot;
        uint64 postVersion;
        uint64 inputCount;
        uint64 keptCount;
        bytes32 outputsSha3_256;
        bytes32 daCommitment;
        uint256 forcedFrom;
        uint256 forcedTo;
        uint256 anchorBlock;
        bytes32 forcedAccTo;
        S.TaoBoundary oldBoundary;
        S.TaoBoundary newBoundary;
        uint64 outboxCount;
        bytes32 outboxRoot;
        bytes32 alphaEffects;
        uint128 gasUsedTotal;
        uint128 provingCostTotal;
    }

    /// The frozen 808-byte #205 statement contains its two 152-byte boundaries
    /// at byte offsets [464, 768). Reuse that encoder rather than altering v2.
    /// This builds the legacy statement and copies 304 bytes, so it costs more
    /// gas than an inlined boundary encoder.
    function boundaries(S.TaoBoundary memory oldBoundary, S.TaoBoundary memory newBoundary)
        internal
        pure
        returns (bytes memory out)
    {
        S.Statement memory legacy;
        legacy.oldState = oldBoundary;
        legacy.newState = newBoundary;
        return copyLegacyBoundaries(S.encode(legacy));
    }

    /// `encoded` is a complete canonical v2 statement; only its boundary range
    /// is copied. Callers must supply the exact frozen 808-byte layout.
    function copyLegacyBoundaries(bytes memory encoded) internal pure returns (bytes memory out) {
        assert(encoded.length == 808);
        out = new bytes(304);
        // The allocation has 320 bytes of padded data. Copy nine full words,
        // then the last 16 bytes, clearing the remaining padding in that word.
        // The final 32-byte read remains within the 808-byte legacy payload.
        assembly ("memory-safe") {
            let src := add(add(encoded, 32), 464)
            let dst := add(out, 32)
            for { let i := 0 } lt(i, 288) { i := add(i, 32) } {
                mstore(add(dst, i), mload(add(src, i)))
            }
            mstore(add(dst, 288), and(mload(add(src, 288)), shl(128, not(0))))
        }
    }

    function encode(Transition memory t) internal pure returns (bytes memory) {
        return bytes.concat(
            abi.encodePacked("ranvier/v3/transition/v1", bytes1(0)),
            abi.encodePacked(t.chainId, t.vault, t.queue, t.instance, t.executionSpecDigest, t.predecessor),
            abi.encodePacked(t.height, t.epoch, t.mode, t.preRoot, t.preVersion, t.postRoot, t.postVersion),
            abi.encodePacked(t.inputCount, t.keptCount, t.outputsSha3_256, t.daCommitment),
            abi.encodePacked(t.forcedFrom, t.forcedTo, t.anchorBlock, t.forcedAccTo),
            boundaries(t.oldBoundary, t.newBoundary),
            abi.encodePacked(t.outboxCount, t.outboxRoot, t.alphaEffects, t.gasUsedTotal, t.provingCostTotal)
        );
    }

    /// Proposed head digest only; a valid proof and admission are still required.
    function digest(Transition memory t) internal pure returns (bytes32) {
        return sha256(encode(t));
    }
}
