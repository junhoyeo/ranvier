// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.28;

import {ForcedQueueV3} from "./ForcedQueueV3.sol";
import {DAEnvelopeCommitment} from "./DAEnvelopeCommitment.sol";

/// Unqualified acceptance component. No concrete production verifier, guest
/// public-values schema, settlement state transition, or escape redemption exists.
/// A concrete integration must derive its canonical public values and verify a
/// pinned guest key; this abstract hook is not itself a security boundary.
abstract contract ForcedQueueAcceptanceV3 {
    struct QueueConfig {
        uint256 maxTxWork;
        uint256 workOverhead;
        uint256 byteOverhead;
        uint256 workPerByte;
        uint256 batchWork;
        uint256 batchBytes;
        uint256 blockEntryCap;
        uint256 blockWorkCap;
        uint256 blockByteCap;
        uint256 workPrice;
    }
    ForcedQueueV3 public immutable QUEUE;
    uint256 public immutable K;
    uint256 public immutable MAX_ANCHOR_AGE;
    uint256 public immutable GRACE;
    uint256 public immutable MAX_ENVELOPE_BYTES;
    uint256 public immutable EXPIRY_WINDOW;
    uint256 public lastAnchor;
    bool public escaped;

    event Accepted(uint256 indexed from, uint256 indexed to, uint256 anchor, bytes32 accumulator, bytes32 daDigest);
    event EscapeTriggered(uint256 indexed oldest);

    constructor(QueueConfig memory c, uint256 k, uint256 maxAnchorAge, uint256 grace, uint256 maxEnvelopeBytes) {
        require(k > 0 && maxAnchorAge > 0 && maxEnvelopeBytes > 0 && maxEnvelopeBytes <= type(uint64).max,
            "invalid policy");
        K = k;
        MAX_ANCHOR_AGE = maxAnchorAge;
        GRACE = grace;
        MAX_ENVELOPE_BYTES = maxEnvelopeBytes;
        ForcedQueueV3 queue = new ForcedQueueV3(address(this), c.maxTxWork, c.workOverhead, c.byteOverhead,
            c.workPerByte, c.batchWork, c.batchBytes, c.blockEntryCap, c.blockWorkCap, c.blockByteCap, c.workPrice);
        QUEUE = queue;
        uint256 delay = queue.DEADLINE_BLOCKS();
        require(maxAnchorAge <= type(uint256).max - delay
            && grace <= type(uint256).max - delay - maxAnchorAge, "invalid expiry");
        uint256 window = delay + maxAnchorAge + grace;
        require(window < type(uint256).max - block.number, "unreachable expiry");
        EXPIRY_WINDOW = window;
    }

    /// This provisional encoding is NOT the guest public-values schema.
    /// Override must verify a pinned guest key over the canonical derived values.
    function _verifyAcceptance(bytes memory derivedValues, bytes calldata proof) internal view virtual returns (bool);

    /// Called only from the integrating vault's single settlement entrypoint.
    /// That entrypoint must atomically verify and apply the canonical transition.
    function _accept(uint256 from, uint256 to, uint256 anchor, bytes calldata envelope, bytes calldata proof) internal {
        require(!escaped, "escaped");
        require(msg.sender == tx.origin && msg.sender.code.length == 0, "direct EOA only");
        require(!_overdue(), "escape required");
        require(envelope.length > 0 && envelope.length <= MAX_ENVELOPE_BYTES, "invalid envelope length");
        require(anchor < block.number && block.number - anchor <= MAX_ANCHOR_AGE && anchor >= lastAnchor,
            "invalid anchor");
        require(from == QUEUE.cursor() && to >= from && to <= QUEUE.tail(), "invalid range");
        uint256 count = to - from;
        require(count <= K, "too many");
        uint256 due = QUEUE.dueAt(anchor);
        uint256 required = due > from ? due - from : 0;
        if (required > K) required = K;
        require(count >= required, "missing due");
        if (count != 0) require(QUEUE.enqueueBlock(to - 1) <= anchor, "post-anchor entry");
        (bytes32 accumulator,,,) = QUEUE.checkpoints(to);
        bytes32 digest = DAEnvelopeCommitment.digest(envelope);
        bytes memory values = abi.encode("ranvier/forced-acceptance/provisional/v3", block.chainid, address(this),
            address(QUEUE), from, to, anchor, accumulator, digest);
        require(_verifyAcceptance(values, proof), "invalid proof");
        lastAnchor = anchor;
        QUEUE.consume(from, to, accumulator, msg.sender);
        emit Accepted(from, to, anchor, accumulator, digest);
    }

    function admissionOpen() external view returns (bool) {
        return !escaped && block.number < type(uint256).max - EXPIRY_WINDOW && !_overdue();
    }

    function _overdue() internal view returns (bool) {
        uint256 oldest = QUEUE.cursor();
        if (oldest == QUEUE.tail()) return false;
        uint256 enqueued = QUEUE.enqueueBlock(oldest);
        return block.number >= enqueued
            && block.number - enqueued > EXPIRY_WINDOW;
    }

    /// Redemption remains an integration task.
    function triggerEscape() external {
        require(!escaped, "escaped");
        require(_overdue(), "not overdue");
        uint256 oldest = QUEUE.cursor();
        escaped = true;
        QUEUE.close();
        emit EscapeTriggered(oldest);
    }
}
