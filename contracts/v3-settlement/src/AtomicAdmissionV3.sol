// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {ForcedQueueV3} from "./ForcedQueueV3.sol";
import {DAEnvelopeCommitment} from "./DAEnvelopeCommitment.sol";
import {V3Transition as V} from "tao-proof/src/V3Transition.sol";
import {TaoProofStatement as S} from "tao-proof/src/TaoProofStatement.sol";
import {ISP1Verifier} from "tao-proof/src/ISP1Verifier.sol";
import {ExitPolicyV3} from "./ExitPolicyV3.sol";

/// Incomplete internal integration, not a deployable vault. A derived vault
/// must authenticate deposits through its own immutable inbox, establish real
/// native custody, and implement redemption and direct-JMT escape separately.
abstract contract AtomicAdmissionV3 {
    /// Owner-selected no-Alpha effects tag, Keccak-256 with no trailing NUL.
    bytes32 public constant ALPHA_EMPTY = keccak256("ranvier/v3/alpha-effects/none/v1");
    struct QueueConfig {
        uint256 maxTxWork; uint256 workOverhead; uint256 byteOverhead; uint256 workPerByte;
        uint256 batchWork; uint256 batchBytes; uint256 blockEntryCap; uint256 blockWorkCap;
        uint256 blockByteCap; uint256 workPrice; uint256 maxTxBytes;
    }
    ForcedQueueV3 public immutable QUEUE;
    ISP1Verifier public immutable verifier;
    bytes32 public immutable verifierCodehash;
    bytes32 public immutable vkey;
    bytes32 public immutable genesisRoot;
    uint64 public immutable genesisVersion;
    bytes32 public immutable executionSpecHash;
    bytes32 public immutable fullSpecSha3;
    bytes32 public immutable exitPolicyHash;
    bytes32 public immutable instance;
    uint256 public immutable K;
    uint256 public immutable MAX_ANCHOR_AGE;
    uint256 public immutable MAX_ENVELOPE_BYTES;
    uint256 public immutable EXPIRY_WINDOW;
    bytes32 public acceptedHead;
    uint64 public acceptedHeight;
    uint64 public acceptedEpoch;
    bytes32 public acceptedRoot;
    uint64 public acceptedVersion;
    S.TaoBoundary public acceptedBoundary;
    uint256 public lastAnchor;
    bool public escaped;
    mapping(uint64 => bytes32) public outboxRoot;
    mapping(uint64 => uint64) public outboxCount;
    event Genesis(bytes32 root, uint64 version, bytes32 executionSpecHash);
    event HeadAccepted(uint64 indexed height, bytes32 head, bytes32 daCommitment);
    event EscapeTriggered(uint256 oldest);
    error Invalid();

    constructor(QueueConfig memory c, uint256 k, uint256 maxAge, uint256 grace, uint256 maxEnvelope,
        bytes32 genesisRoot_, uint64 genesisVersion_, bytes32 fullSpecSha3_, bytes memory policyBytes,
        address verifier_, bytes32 verifierHash_, bytes32 vkey_)
    {
        if (k == 0 || maxAge == 0 || maxEnvelope == 0 || maxEnvelope > type(uint64).max
            || genesisRoot_ == bytes32(0) || fullSpecSha3_ == bytes32(0)
            || verifier_.code.length == 0 || verifierHash_ == bytes32(0) || verifier_.codehash != verifierHash_
            || vkey_ == bytes32(0)) revert Invalid();
        QUEUE = new ForcedQueueV3(address(this), c.maxTxWork, c.workOverhead, c.byteOverhead,
            c.workPerByte, c.batchWork, c.batchBytes, c.blockEntryCap, c.blockWorkCap, c.blockByteCap, c.workPrice, c.maxTxBytes);
        K = k; MAX_ANCHOR_AGE = maxAge; MAX_ENVELOPE_BYTES = maxEnvelope;
        uint256 expiry = QUEUE.DEADLINE_BLOCKS() + maxAge + grace;
        if (expiry >= type(uint256).max - block.number) revert Invalid();
        EXPIRY_WINDOW = expiry;
        genesisRoot = genesisRoot_; genesisVersion = genesisVersion_;
        fullSpecSha3 = fullSpecSha3_;
        bytes32 policyHash = ExitPolicyV3.policyHash(policyBytes);
        exitPolicyHash = policyHash;
        executionSpecHash = keccak256(abi.encodePacked("ranvier/v3-spec-commitment/v1", fullSpecSha3_, policyHash));
        instance = keccak256(abi.encode(keccak256("ranvier/v3-instance/v1"), block.chainid, address(this), vkey_, genesisRoot_));
        verifier = ISP1Verifier(verifier_); verifierCodehash = verifierHash_; vkey = vkey_;
        acceptedRoot = genesisRoot_; acceptedVersion = genesisVersion_;
        emit Genesis(genesisRoot_, genesisVersion_, executionSpecHash);
    }

    /// Derived contract must expose this exact view to the paired queue and
    /// block its own deposit intake when false.
    function _admissionOpen() internal view returns (bool) {
        return !escaped && block.number < type(uint256).max - EXPIRY_WINDOW && !_overdue();
    }
    function _overdue() internal view returns (bool) {
        uint256 cursor = QUEUE.cursor();
        if (cursor == QUEUE.tail()) return false;
        uint256 enqueued = QUEUE.enqueueBlock(cursor);
        return block.number >= enqueued && block.number - enqueued > EXPIRY_WINDOW;
    }
    /// Must freeze the immutable custody inbox and snapshot its tail atomically.
    function _freezeInbox() internal virtual;
    /// Must authenticate both exact deposit prefixes against same paired inbox,
    /// enforce maturation/caps, and validate all custody-specific obligations.
    function _validateDeposits(S.TaoBoundary memory oldB, S.TaoBoundary memory newB, uint256 anchor) internal view virtual;

    function _triggerEscape() internal {
        if (escaped || !_overdue()) revert Invalid();
        uint256 oldest = QUEUE.cursor();
        escaped = true;
        QUEUE.close();
        _freezeInbox();
        emit EscapeTriggered(oldest);
    }

    function _submitV3(V.Transition calldata t, bytes calldata envelope, bytes calldata proof) internal {
        if (escaped || _overdue() || msg.sender != tx.origin || msg.sender.code.length != 0
            || envelope.length == 0 || envelope.length > MAX_ENVELOPE_BYTES || t.chainId != block.chainid
            || t.vault != address(this) || t.queue != address(QUEUE) || t.instance != instance
            || t.executionSpecDigest != executionSpecHash || t.alphaEffects != ALPHA_EMPTY || t.predecessor != acceptedHead
            || t.height != acceptedHeight + 1 || t.epoch < acceptedEpoch || t.mode != 0
            || t.preRoot != acceptedRoot || t.preVersion != acceptedVersion
            || !S.equal(t.oldBoundary, acceptedBoundary) || t.keptCount > t.inputCount
            || t.postVersion != t.preVersion + t.keptCount
            || t.daCommitment != DAEnvelopeCommitment.digest(envelope)
            || t.anchorBlock >= block.number || t.anchorBlock < lastAnchor
            || block.number - t.anchorBlock > MAX_ANCHOR_AGE
            || t.forcedFrom != QUEUE.cursor() || t.forcedTo < t.forcedFrom || t.forcedTo > QUEUE.tail()
            || t.forcedTo - t.forcedFrom > K || verifierCodehash != address(verifier).codehash) revert Invalid();
        uint256 due = QUEUE.dueAt(t.anchorBlock);
        uint256 required = due > t.forcedFrom ? due - t.forcedFrom : 0;
        if (required > K) required = K;
        if (t.forcedTo - t.forcedFrom < required
            || (t.forcedTo > t.forcedFrom && QUEUE.enqueueBlock(t.forcedTo - 1) > t.anchorBlock)) revert Invalid();
        (bytes32 acc,,,) = QUEUE.checkpoints(t.forcedTo);
        if (acc != t.forcedAccTo) revert Invalid();
        S.TaoBoundary memory o = t.oldBoundary; S.TaoBoundary memory n = t.newBoundary;
        if (n.depositsCount < o.depositsCount || n.depositsCumulative < o.depositsCumulative
            || n.issuedWithdrawals < o.issuedWithdrawals || n.issuedDepositRefunds < o.issuedDepositRefunds
            || n.feeAccountTransferred < o.feeAccountTransferred || n.escrowDeposited < o.escrowDeposited
            || n.escrowRefunded < o.escrowRefunded || n.escrowRefunded > n.escrowDeposited
            || n.escrowRefunded > n.feeAccountTransferred) revert Invalid();
        uint128 consumed = n.depositsCumulative - o.depositsCumulative;
        uint128 refunds = n.issuedDepositRefunds - o.issuedDepositRefunds;
        uint128 withdrawals = n.issuedWithdrawals - o.issuedWithdrawals;
        if (refunds > consumed || withdrawals > o.supply + consumed - refunds
            || n.supply != o.supply + consumed - refunds - withdrawals
            || ((t.outboxCount == 0) != (t.outboxRoot == bytes32(0)))
            || (t.postRoot == t.preRoot && n.depositsCount == o.depositsCount && t.forcedTo == t.forcedFrom)) revert Invalid();
        _validateDeposits(o, n, t.anchorBlock);
        bytes memory values = V.encode(t);
        verifier.verifyProof(vkey, values, proof);
        acceptedHead = sha256(values); acceptedHeight = t.height; acceptedEpoch = t.epoch;
        acceptedRoot = t.postRoot; acceptedVersion = t.postVersion; acceptedBoundary = n;
        outboxRoot[t.height] = t.outboxRoot; outboxCount[t.height] = t.outboxCount; lastAnchor = t.anchorBlock;
        QUEUE.consume(t.forcedFrom, t.forcedTo, acc, msg.sender);
        emit HeadAccepted(t.height, acceptedHead, t.daCommitment);
    }
}
