// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {TaoProofStatement as S} from "./TaoProofStatement.sol";
import {V3Transition as V} from "./V3Transition.sol";

/// Experimental, pure composition of canonical v3 transition public values.
/// It neither verifies an SP1 proof nor authorizes settlement, custody, data
/// availability, or an L1 head advance. A future verifier must authenticate
/// every child under the separately pinned generic child key before treating
/// the result as anything other than a codec value.
library V3Aggregate {
    /// `ranvier/v3/aggregate/v1` plus NUL.
    bytes internal constant DOMAIN = "ranvier/v3/aggregate/v1";
    /// `ranvier/v3/aggregate/children/v1` plus NUL.
    bytes internal constant CHILDREN_DOMAIN = "ranvier/v3/aggregate/children/v1";
    /// `ranvier/v3/aggregate/outboxes/v1` plus NUL.
    bytes internal constant OUTBOXES_DOMAIN = "ranvier/v3/aggregate/outboxes/v1";
    /// `ranvier/v3/aggregate/da/v1` plus NUL.
    bytes internal constant DA_DOMAIN = "ranvier/v3/aggregate/da/v1";
    /// `ranvier/v3/aggregate/outputs/v1` plus NUL.
    bytes internal constant OUTPUTS_DOMAIN = "ranvier/v3/aggregate/outputs/v1";
    /// `ranvier/v3/aggregate/alpha-effects/v1` plus NUL.
    bytes internal constant ALPHA_EFFECTS_DOMAIN = "ranvier/v3/aggregate/alpha-effects/v1";
    /// `ranvier/v3/aggregate/forced-checkpoints/v1` plus NUL.
    bytes internal constant FORCED_CHECKPOINTS_DOMAIN = "ranvier/v3/aggregate/forced-checkpoints/v1";

    uint256 internal constant ENCODED_LEN = 1041;
    uint256 internal constant MAX_CHILDREN = 64;
    uint8 internal constant MODE_V3 = 0;
    /// SP1's KoalaBear base-field modulus. Deferred-verification inputs use
    /// canonical field representatives, never arbitrary 32-bit words.
    uint32 internal constant KOALABEAR_MODULUS = 0x7f000001;
    /// Keccak-256(`ranvier/v3/alpha-effects/none/v1`), with no NUL.
    bytes32 internal constant ALPHA_EMPTY = 0x62a55f8885b504f931cde06ce0d7a89bcbeb7312aa25022c052acaf7cf337fa7;

    /// `childVk` is the SP1 deferred-verification digest represented as eight
    /// u32 words. It is not automatically interchangeable with an L1
    /// verifier-key `bytes32` representation.
    struct AggregateTransition {
        uint32[8] childVk;
        uint64 childCount;
        uint256 chainId;
        address vault;
        address queue;
        bytes32 instance;
        bytes32 executionSpecDigest;
        uint64 epoch;
        uint8 mode;
        bytes32 predecessor;
        uint64 firstHeight;
        uint64 lastHeight;
        /// SHA-256 of the last raw, canonical 906-byte child public values.
        bytes32 successor;
        bytes32 preRoot;
        uint64 preVersion;
        bytes32 postRoot;
        uint64 postVersion;
        uint64 inputCount;
        uint64 keptCount;
        uint128 gasUsedTotal;
        uint128 provingCostTotal;
        uint256 forcedFrom;
        uint256 forcedTo;
        uint256 anchorBlock;
        bytes32 forcedAccTo;
        S.TaoBoundary oldBoundary;
        S.TaoBoundary newBoundary;
        bytes32 childrenDigest;
        bytes32 outboxesDigest;
        bytes32 daDigest;
        bytes32 outputsDigest;
        bytes32 alphaEffectsDigest;
        /// Ordered commitment to every child forced-cursor accumulator checkpoint.
        bytes32 forcedCheckpointsDigest;
    }

    error EmptyChildren();
    error TooManyChildren(uint256 actual);
    error NonCanonicalChildVk(uint256 word, uint32 value);
    error ZeroChildVk();
    error UnknownMode(uint256 index, uint8 mode);
    error ForcedRangeDecreases(uint256 index);
    error KeptExceedsInput(uint256 index);
    error PostVersionOverflow(uint256 index);
    error PostVersionMismatch(uint256 index);
    error BoundaryMonotonicity(uint256 index);
    error EscrowInvariant(uint256 index);
    error RefundExceedsConsumed(uint256 index);
    error SupplyInvariant(uint256 index);
    error OutboxInvariant(uint256 index);
    error NoProgress(uint256 index);
    error AlphaEffectsMismatch(uint256 index);
    error ContextMismatch(uint256 index);
    error HeightOverflow(uint256 index);
    error HeightDiscontinuity(uint256 index);
    error PredecessorMismatch(uint256 index);
    error StateBoundaryMismatch(uint256 index);
    error ForcedContinuityMismatch(uint256 index);
    error AccountingOverflow(uint8 field);

    /// Composes a bounded, contiguous run of already-authenticated child
    /// public values. The caller supplies the one pinned child guest key; no
    /// child is allowed to echo or select a key for itself.
    ///
    /// This is deliberately an experimental codec helper. It makes no proof
    /// verification or settlement claim, and the aggregate successor remains
    /// the final *child* public-values digest, never `digest(aggregate)`.
    function compose(uint32[8] memory childVk, V.Transition[] memory children)
        internal
        pure
        returns (AggregateTransition memory aggregate)
    {
        uint256 length = children.length;
        if (length == 0) revert EmptyChildren();
        if (length > MAX_CHILDREN) revert TooManyChildren(length);
        _validateChildVk(childVk);

        V.Transition memory first = children[0];
        bytes32[] memory childDigests = new bytes32[](length);
        uint64 inputCount;
        uint64 keptCount;
        uint128 gasUsedTotal;
        uint128 provingCostTotal;

        for (uint256 index; index < length; ++index) {
            V.Transition memory child = children[index];
            _validateChild(index, child);
            if (index != 0) {
                _validateContext(first, child, index);
                _validateAdjacency(index, children[index - 1], childDigests[index - 1], child);
            }

            inputCount = _add64(inputCount, child.inputCount, 0);
            keptCount = _add64(keptCount, child.keptCount, 1);
            gasUsedTotal = _add128(gasUsedTotal, child.gasUsedTotal, 2);
            provingCostTotal = _add128(provingCostTotal, child.provingCostTotal, 3);
            childDigests[index] = V.digest(child);
        }

        V.Transition memory last = children[length - 1];
        uint64 childCount = uint64(length);
        aggregate = AggregateTransition({
            childVk: childVk,
            childCount: childCount,
            chainId: first.chainId,
            vault: first.vault,
            queue: first.queue,
            instance: first.instance,
            executionSpecDigest: first.executionSpecDigest,
            epoch: first.epoch,
            mode: first.mode,
            predecessor: first.predecessor,
            firstHeight: first.height,
            lastHeight: last.height,
            successor: childDigests[length - 1],
            preRoot: first.preRoot,
            preVersion: first.preVersion,
            postRoot: last.postRoot,
            postVersion: last.postVersion,
            inputCount: inputCount,
            keptCount: keptCount,
            gasUsedTotal: gasUsedTotal,
            provingCostTotal: provingCostTotal,
            forcedFrom: first.forcedFrom,
            forcedTo: last.forcedTo,
            anchorBlock: first.anchorBlock,
            forcedAccTo: last.forcedAccTo,
            oldBoundary: first.oldBoundary,
            newBoundary: last.newBoundary,
            childrenDigest: _childrenDigest(childVk, childCount, childDigests),
            outboxesDigest: _outboxesDigest(children, childCount),
            daDigest: _daDigest(children, childCount),
            outputsDigest: _outputsDigest(children, childCount),
            alphaEffectsDigest: _alphaEffectsDigest(children, childCount),
            forcedCheckpointsDigest: _forcedCheckpointsDigest(children, childCount)
        });
    }

    /// Exact fixed-width aggregate bytes. All integers are unsigned big endian;
    /// there is no ABI padding, length prefix, or text hex in the wire value.
    function encode(AggregateTransition memory aggregate) internal pure returns (bytes memory) {
        return bytes.concat(
            abi.encodePacked(DOMAIN, bytes1(0)),
            _childVkBytes(aggregate.childVk),
            abi.encodePacked(aggregate.childCount),
            _context(aggregate),
            _endpoints(aggregate),
            _totalsAndForced(aggregate),
            V.boundaries(aggregate.oldBoundary, aggregate.newBoundary),
            abi.encodePacked(
                aggregate.childrenDigest,
                aggregate.outboxesDigest,
                aggregate.daDigest,
                aggregate.outputsDigest,
                aggregate.alphaEffectsDigest,
                aggregate.forcedCheckpointsDigest
            )
        );
    }

    function _context(AggregateTransition memory aggregate) private pure returns (bytes memory) {
        return abi.encodePacked(
            aggregate.chainId,
            aggregate.vault,
            aggregate.queue,
            aggregate.instance,
            aggregate.executionSpecDigest,
            aggregate.epoch,
            aggregate.mode,
            aggregate.predecessor
        );
    }

    function _endpoints(AggregateTransition memory aggregate) private pure returns (bytes memory) {
        return abi.encodePacked(
            aggregate.firstHeight,
            aggregate.lastHeight,
            aggregate.successor,
            aggregate.preRoot,
            aggregate.preVersion,
            aggregate.postRoot,
            aggregate.postVersion
        );
    }

    function _totalsAndForced(AggregateTransition memory aggregate) private pure returns (bytes memory) {
        return abi.encodePacked(
            aggregate.inputCount,
            aggregate.keptCount,
            aggregate.gasUsedTotal,
            aggregate.provingCostTotal,
            aggregate.forcedFrom,
            aggregate.forcedTo,
            aggregate.anchorBlock,
            aggregate.forcedAccTo
        );
    }

    /// SHA-256 of `encode(aggregate)`. It is not the successor of a later v3
    /// child: that successor is the final raw child public-values digest.
    function digest(AggregateTransition memory aggregate) internal pure returns (bytes32) {
        return sha256(encode(aggregate));
    }

    /// Composition is only meaningful for an SP1 syscall key represented by
    /// canonical KoalaBear field elements. `encode` intentionally does not
    /// apply this policy so a structurally decoded aggregate remains exactly
    /// serializable; the check belongs at the admission-like compose boundary.
    function _validateChildVk(uint32[8] memory childVk) private pure {
        bool nonzero;
        for (uint256 word; word < childVk.length; ++word) {
            uint32 value = childVk[word];
            if (value >= KOALABEAR_MODULUS) revert NonCanonicalChildVk(word, value);
            if (value != 0) nonzero = true;
        }
        if (!nonzero) revert ZeroChildVk();
    }

    function _validateChild(uint256 index, V.Transition memory child) private pure {
        if (child.mode != MODE_V3) revert UnknownMode(index, child.mode);
        if (child.alphaEffects != ALPHA_EMPTY) revert AlphaEffectsMismatch(index);
        if (child.forcedFrom > child.forcedTo) revert ForcedRangeDecreases(index);
        if (child.keptCount > child.inputCount) revert KeptExceedsInput(index);
        if (child.keptCount > type(uint64).max - child.preVersion) revert PostVersionOverflow(index);
        if (child.postVersion != child.preVersion + child.keptCount) revert PostVersionMismatch(index);
        _validateBoundary(index, child.oldBoundary, child.newBoundary);
        if ((child.outboxCount == 0) != (child.outboxRoot == bytes32(0))) revert OutboxInvariant(index);
        if (
            child.postRoot == child.preRoot && child.newBoundary.depositsCount == child.oldBoundary.depositsCount
                && child.forcedTo == child.forcedFrom
        ) revert NoProgress(index);
    }

    function _validateContext(V.Transition memory first, V.Transition memory child, uint256 index) private pure {
        if (
            child.chainId != first.chainId || child.vault != first.vault || child.queue != first.queue
                || child.instance != first.instance || child.executionSpecDigest != first.executionSpecDigest
                || child.epoch != first.epoch || child.mode != first.mode || child.anchorBlock != first.anchorBlock
        ) revert ContextMismatch(index);
    }

    function _validateAdjacency(
        uint256 index,
        V.Transition memory prior,
        bytes32 priorDigest,
        V.Transition memory child
    ) private pure {
        if (prior.height == type(uint64).max) revert HeightOverflow(index);
        if (child.height != prior.height + 1) revert HeightDiscontinuity(index);
        if (child.predecessor != priorDigest) revert PredecessorMismatch(index);
        if (
            child.preRoot != prior.postRoot || child.preVersion != prior.postVersion
                || !S.equal(child.oldBoundary, prior.newBoundary)
        ) revert StateBoundaryMismatch(index);
        if (child.forcedFrom != prior.forcedTo) revert ForcedContinuityMismatch(index);
    }

    function _validateBoundary(uint256 index, S.TaoBoundary memory oldBoundary, S.TaoBoundary memory newBoundary)
        private
        pure
    {
        if (
            newBoundary.depositsCount < oldBoundary.depositsCount
                || newBoundary.depositsCumulative < oldBoundary.depositsCumulative
                || newBoundary.issuedWithdrawals < oldBoundary.issuedWithdrawals
                || newBoundary.issuedDepositRefunds < oldBoundary.issuedDepositRefunds
                || newBoundary.feeAccountTransferred < oldBoundary.feeAccountTransferred
                || newBoundary.escrowDeposited < oldBoundary.escrowDeposited
                || newBoundary.escrowRefunded < oldBoundary.escrowRefunded
        ) revert BoundaryMonotonicity(index);
        if (
            oldBoundary.escrowRefunded > oldBoundary.escrowDeposited
                || oldBoundary.escrowRefunded > oldBoundary.feeAccountTransferred
                || newBoundary.escrowRefunded > newBoundary.escrowDeposited
                || newBoundary.escrowRefunded > newBoundary.feeAccountTransferred
        ) revert EscrowInvariant(index);

        uint128 consumed = newBoundary.depositsCumulative - oldBoundary.depositsCumulative;
        uint128 refunds = newBoundary.issuedDepositRefunds - oldBoundary.issuedDepositRefunds;
        uint128 withdrawals = newBoundary.issuedWithdrawals - oldBoundary.issuedWithdrawals;
        if (refunds > consumed) revert RefundExceedsConsumed(index);
        if (consumed > type(uint128).max - oldBoundary.supply) revert SupplyInvariant(index);
        uint128 afterConsumption = oldBoundary.supply + consumed;
        // `refunds <= consumed <= afterConsumption`, so this subtraction cannot underflow.
        uint128 afterRefunds = afterConsumption - refunds;
        if (withdrawals > afterRefunds || newBoundary.supply != afterRefunds - withdrawals) {
            revert SupplyInvariant(index);
        }
    }

    function _childrenDigest(uint32[8] memory childVk, uint64 childCount, bytes32[] memory childDigests)
        private
        pure
        returns (bytes32)
    {
        bytes memory preimage = bytes.concat(
            abi.encodePacked(CHILDREN_DOMAIN, bytes1(0)), _childVkBytes(childVk), abi.encodePacked(childCount)
        );
        for (uint256 index; index < childDigests.length; ++index) {
            preimage = bytes.concat(preimage, abi.encodePacked(uint64(index), childDigests[index]));
        }
        return sha256(preimage);
    }

    function _outboxesDigest(V.Transition[] memory children, uint64 childCount) private pure returns (bytes32) {
        bytes memory preimage = bytes.concat(abi.encodePacked(OUTBOXES_DOMAIN, bytes1(0)), abi.encodePacked(childCount));
        for (uint256 index; index < children.length; ++index) {
            V.Transition memory child = children[index];
            preimage = bytes.concat(
                preimage, abi.encodePacked(uint64(index), child.height, child.outboxCount, child.outboxRoot)
            );
        }
        return sha256(preimage);
    }

    function _daDigest(V.Transition[] memory children, uint64 childCount) private pure returns (bytes32) {
        bytes memory preimage = bytes.concat(abi.encodePacked(DA_DOMAIN, bytes1(0)), abi.encodePacked(childCount));
        for (uint256 index; index < children.length; ++index) {
            V.Transition memory child = children[index];
            preimage = bytes.concat(preimage, abi.encodePacked(uint64(index), child.height, child.daCommitment));
        }
        return sha256(preimage);
    }

    function _outputsDigest(V.Transition[] memory children, uint64 childCount) private pure returns (bytes32) {
        bytes memory preimage = bytes.concat(abi.encodePacked(OUTPUTS_DOMAIN, bytes1(0)), abi.encodePacked(childCount));
        for (uint256 index; index < children.length; ++index) {
            preimage = bytes.concat(preimage, abi.encodePacked(uint64(index), children[index].outputsSha3_256));
        }
        return sha256(preimage);
    }

    function _alphaEffectsDigest(V.Transition[] memory children, uint64 childCount) private pure returns (bytes32) {
        bytes memory preimage =
            bytes.concat(abi.encodePacked(ALPHA_EFFECTS_DOMAIN, bytes1(0)), abi.encodePacked(childCount));
        for (uint256 index; index < children.length; ++index) {
            preimage = bytes.concat(preimage, abi.encodePacked(uint64(index), children[index].alphaEffects));
        }
        return sha256(preimage);
    }

    function _forcedCheckpointsDigest(V.Transition[] memory children, uint64 childCount)
        private
        pure
        returns (bytes32)
    {
        bytes memory preimage = bytes.concat(
            abi.encodePacked(FORCED_CHECKPOINTS_DOMAIN, bytes1(0)), abi.encodePacked(childCount)
        );
        for (uint256 index; index < children.length; ++index) {
            V.Transition memory child = children[index];
            preimage = bytes.concat(preimage, abi.encodePacked(uint64(index), child.forcedTo, child.forcedAccTo));
        }
        return sha256(preimage);
    }

    function _childVkBytes(uint32[8] memory childVk) private pure returns (bytes memory) {
        return abi.encodePacked(
            childVk[0], childVk[1], childVk[2], childVk[3], childVk[4], childVk[5], childVk[6], childVk[7]
        );
    }

    function _add64(uint64 total, uint64 value, uint8 field) private pure returns (uint64) {
        if (value > type(uint64).max - total) revert AccountingOverflow(field);
        return total + value;
    }

    function _add128(uint128 total, uint128 value, uint8 field) private pure returns (uint128) {
        if (value > type(uint128).max - total) revert AccountingOverflow(field);
        return total + value;
    }
}
