// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {ForcedQueueV3} from "./ForcedQueueV3.sol";
import {DAEnvelopeCommitment} from "./DAEnvelopeCommitment.sol";
import {V3Aggregate as A} from "tao-proof/src/V3Aggregate.sol";
import {V3Transition as V} from "tao-proof/src/V3Transition.sol";
import {TaoProofStatement as S} from "tao-proof/src/TaoProofStatement.sol";
import {ISP1Verifier} from "tao-proof/src/ISP1Verifier.sol";
import {ExitPolicyV3} from "./ExitPolicyV3.sol";
import {IAggregateComposerV3} from "./AggregateComposerV3.sol";

/// @notice Admission state shared by aggregate-only v3 custody vaults.
/// @dev The outer verifier authenticates one canonical 1041-byte aggregate
/// value.  The aggregate itself binds all canonical 906-byte child values; L1
/// independently checks every child fact which depends on L1 queue, inbox, or
/// calldata state.  There is intentionally no single-child normal submission
/// entry point in this contract.
abstract contract AggregateAdmissionV3 {
    /// Owner-selected no-Alpha effects tag, Keccak-256 with no trailing NUL.
    bytes32 public constant ALPHA_EMPTY = keccak256("ranvier/v3/alpha-effects/none/v1");
    uint32 private constant KOALABEAR_MODULUS = 0x7f000001;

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
        uint256 maxTxBytes;
    }

    ForcedQueueV3 public immutable QUEUE;
    /// Pinned outer SP1 Groth16 verifier.  It is called exactly once for a
    /// successful aggregate submission.
    ISP1Verifier public immutable verifier;
    bytes32 public immutable verifierCodehash;
    /// Pinned external canonical codec.  Its exact deployed runtime is
    /// checked again before every submission so the vault cannot be silently
    /// redirected to a different aggregate codec after deployment.
    IAggregateComposerV3 public immutable composer;
    bytes32 public immutable composerCodehash;
    /// Outer aggregate guest verification key, not the deferred child key.
    bytes32 public immutable aggregateVkey;
    /// Pinned generic child deferred-verification key words.  There is no
    /// mutator; this storage array is assigned only in the constructor.
    uint32[8] public childVk;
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
    bool public initialized;
    bool public escaped;

    mapping(uint64 => bytes32) public outboxRoot;
    mapping(uint64 => uint64) public outboxCount;

    event Genesis(bytes32 root, uint64 version, bytes32 executionSpecHash);
    event Initialized(uint64 indexed height, bytes32 indexed head, bytes32 postRoot, uint64 postVersion);
    event HeadAccepted(uint64 indexed height, bytes32 indexed head, bytes32 daCommitment);
    event AggregateAccepted(
        uint64 indexed firstHeight,
        uint64 indexed lastHeight,
        bytes32 indexed successor,
        uint64 childCount,
        bytes32 aggregatePublicValuesHash
    );
    event EscapeTriggered(uint256 oldest);

    error Invalid();

    constructor(
        QueueConfig memory c,
        uint256 k,
        uint256 maxAge,
        uint256 grace,
        uint256 maxEnvelope,
        bytes32 genesisRoot_,
        uint64 genesisVersion_,
        bytes32 fullSpecSha3_,
        bytes memory policyBytes,
        address verifier_,
        bytes32 verifierHash_,
        bytes32 aggregateVkey_,
        uint32[8] memory childVk_,
        address composer_,
        bytes32 composerHash_
    ) {
        if (
            k == 0 || maxAge == 0 || maxEnvelope == 0 || maxEnvelope > type(uint64).max
                || genesisRoot_ == bytes32(0) || genesisVersion_ == type(uint64).max || fullSpecSha3_ == bytes32(0)
                || verifier_.code.length == 0 || verifierHash_ == bytes32(0) || verifier_.codehash != verifierHash_
                || aggregateVkey_ == bytes32(0) || composer_.code.length == 0 || composerHash_ == bytes32(0)
                || composer_.codehash != composerHash_
        ) revert Invalid();
        _validateChildVk(childVk_);

        QUEUE = new ForcedQueueV3(
            address(this),
            c.maxTxWork,
            c.workOverhead,
            c.byteOverhead,
            c.workPerByte,
            c.batchWork,
            c.batchBytes,
            c.blockEntryCap,
            c.blockWorkCap,
            c.blockByteCap,
            c.workPrice,
            c.maxTxBytes
        );
        K = k;
        MAX_ANCHOR_AGE = maxAge;
        MAX_ENVELOPE_BYTES = maxEnvelope;
        uint256 expiry = QUEUE.DEADLINE_BLOCKS() + maxAge + grace;
        if (expiry >= type(uint256).max - block.number) revert Invalid();
        EXPIRY_WINDOW = expiry;

        genesisRoot = genesisRoot_;
        genesisVersion = genesisVersion_;
        fullSpecSha3 = fullSpecSha3_;
        bytes32 policyHash = ExitPolicyV3.policyHash(policyBytes);
        exitPolicyHash = policyHash;
        executionSpecHash = keccak256(abi.encodePacked("ranvier/v3-spec-commitment/v1", fullSpecSha3_, policyHash));
        // The aggregate proof key is the only bytes32 L1 proof key in this
        // design, so it replaces the direct-child key in the existing instance
        // formula.  The deferred child key remains a separately pinned input
        // to aggregate composition.
        instance = keccak256(
            abi.encode(keccak256("ranvier/v3-instance/v1"), block.chainid, address(this), aggregateVkey_, genesisRoot_)
        );
        verifier = ISP1Verifier(verifier_);
        verifierCodehash = verifierHash_;
        composer = IAggregateComposerV3(composer_);
        composerCodehash = composerHash_;
        aggregateVkey = aggregateVkey_;
        childVk = childVk_;
        acceptedRoot = genesisRoot_;
        acceptedVersion = genesisVersion_;
        emit Genesis(genesisRoot_, genesisVersion_, executionSpecHash);
    }

    /// @notice Returns all child-key words in their canonical aggregate order.
    function childVkWords() external view returns (uint32[8] memory words) {
        words = childVk;
    }

    /// @dev The paired inbox and queue both use this exact view.  Before the
    /// bind proof succeeds there is no user deposit or forced queue intake.
    function _admissionOpen() internal view returns (bool) {
        return initialized && !escaped && block.number < type(uint256).max - EXPIRY_WINDOW && !_overdue();
    }

    function _overdue() internal view returns (bool) {
        uint256 cursor = QUEUE.cursor();
        if (cursor == QUEUE.tail()) return false;
        uint256 enqueued = QUEUE.enqueueBlock(cursor);
        return block.number >= enqueued && block.number - enqueued > EXPIRY_WINDOW;
    }

    /// @dev A custody implementation snapshots its immutable inbox tail on
    /// escape.  It is called only after the queue has become overdue.
    function _freezeInbox() internal virtual;

    /// @dev A custody implementation authenticates both deposit-prefix
    /// endpoints and its own maturity/cap policy for each child transition.
    function _validateDeposits(S.TaoBoundary memory oldB, S.TaoBoundary memory newB, uint256 anchor)
        internal
        view
        virtual;

    function _triggerEscape() internal {
        if (escaped || !_overdue()) revert Invalid();
        uint256 oldest = QUEUE.cursor();
        escaped = true;
        QUEUE.close();
        _freezeInbox();
        emit EscapeTriggered(oldest);
    }

    /// @dev The only proof-admission primitive for aggregate custody vaults.
    /// All storage changes follow the sole outer verifier call, so a proof,
    /// queue, or inbox failure rolls every partial update back.
    function _submitAggregateV3(V.Transition[] calldata children, bytes[] calldata envelopes, bytes calldata proof)
        internal
    {
        uint256 length = children.length;
        if (
            escaped || _overdue() || msg.sender != tx.origin || msg.sender.code.length != 0 || length == 0
                || length != envelopes.length || length > A.MAX_CHILDREN || verifierCodehash != address(verifier).codehash
                || composerCodehash != address(composer).codehash
        ) revert Invalid();
        // Initialization is one typed bind child.  Once bound, an aggregate
        // may contain any nonzero number of consecutive children; requiring
        // two normal children would turn a qualification-fixture convention
        // into an accidental protocol/liveness restriction.
        if (!initialized && length != 1) {
            revert Invalid();
        }

        (A.AggregateTransition memory aggregate, bytes memory aggregateValues, bytes32[] memory childDigests) =
            composer.compose(_childVk(), children);
        _validateAggregateContext(aggregate);

        for (uint256 index; index < length; ++index) {
            uint256 expectedForcedFrom = index == 0 ? QUEUE.cursor() : children[index - 1].forcedTo;
            _validateChildL1(children[index], envelopes[index], aggregate, expectedForcedFrom);
        }

        if (initialized) {
            // `_validateAggregateContext` and aggregate composition already
            // enforce the live state endpoints.  No additional bootstrap-only
            // shape is allowed after initialization.
        } else {
            _validateBindOnly(children[0]);
        }

        // The fixed length is an invariant of the codec.  Keep the admission
        // boundary fail-closed if a future codec edit unexpectedly changes it.
        if (aggregateValues.length != A.ENCODED_LEN) revert Invalid();
        verifier.verifyProof(aggregateVkey, aggregateValues, proof);

        _advance(children, childDigests, aggregate, aggregateValues);
    }

    function _validateAggregateContext(A.AggregateTransition memory aggregate) private view {
        if (
            aggregate.chainId != block.chainid || aggregate.vault != address(this) || aggregate.queue != address(QUEUE)
                || aggregate.instance != instance || aggregate.executionSpecDigest != executionSpecHash
                || aggregate.mode != 0 || aggregate.predecessor != acceptedHead || aggregate.epoch < acceptedEpoch
                || aggregate.firstHeight != acceptedHeight + 1 || aggregate.preRoot != acceptedRoot
                || aggregate.preVersion != acceptedVersion || !S.equal(aggregate.oldBoundary, acceptedBoundary)
                || aggregate.anchorBlock >= block.number || aggregate.anchorBlock < lastAnchor
                || block.number - aggregate.anchorBlock > MAX_ANCHOR_AGE
        ) revert Invalid();
    }

    function _validateChildL1(
        V.Transition calldata child,
        bytes calldata envelope,
        A.AggregateTransition memory aggregate,
        uint256 expectedForcedFrom
    ) private view {
        if (
            envelope.length == 0 || envelope.length > MAX_ENVELOPE_BYTES
                || child.daCommitment != DAEnvelopeCommitment.digest(envelope) || child.chainId != block.chainid
                || child.vault != address(this) || child.queue != address(QUEUE) || child.instance != instance
                || child.executionSpecDigest != executionSpecHash || child.alphaEffects != ALPHA_EMPTY
                || child.epoch != aggregate.epoch || child.mode != 0 || child.anchorBlock != aggregate.anchorBlock
                || child.forcedFrom != expectedForcedFrom || child.forcedTo < child.forcedFrom
                || child.forcedTo > QUEUE.tail() || child.forcedTo - child.forcedFrom > K
        ) revert Invalid();

        uint256 due = QUEUE.dueAt(child.anchorBlock);
        uint256 required = due > child.forcedFrom ? due - child.forcedFrom : 0;
        if (required > K) required = K;
        if (
            child.forcedTo - child.forcedFrom < required
                || (child.forcedTo > child.forcedFrom && QUEUE.enqueueBlock(child.forcedTo - 1) > child.anchorBlock)
        ) revert Invalid();

        (bytes32 accumulator,,,) = QUEUE.checkpoints(child.forcedTo);
        if (accumulator != child.forcedAccTo) revert Invalid();

        S.TaoBoundary memory oldBoundary = child.oldBoundary;
        S.TaoBoundary memory newBoundary = child.newBoundary;
        _validateDeposits(oldBoundary, newBoundary, child.anchorBlock);
    }

    function _validateBindOnly(V.Transition calldata child) private view {
        S.TaoBoundary memory zero;
        (bytes32 checkpointZero,,,) = QUEUE.checkpoints(0);
        if (
            acceptedHeight != 0 || acceptedHead != bytes32(0) || acceptedEpoch != 0 || acceptedRoot != genesisRoot
                || acceptedVersion != genesisVersion || !S.equal(acceptedBoundary, zero) || QUEUE.cursor() != 0
                || QUEUE.tail() != 0 || child.height != 1 || child.epoch != 0 || child.preRoot != genesisRoot
                || child.preVersion != genesisVersion || child.postVersion != genesisVersion + 1
                || child.postRoot == genesisRoot || child.inputCount != 1 || child.keptCount != 1
                || child.forcedFrom != 0 || child.forcedTo != 0 || child.forcedAccTo != checkpointZero
                || child.outboxCount != 0 || child.outboxRoot != bytes32(0)
        ) revert Invalid();
        S.TaoBoundary memory oldBoundary = child.oldBoundary;
        S.TaoBoundary memory newBoundary = child.newBoundary;
        if (!S.equal(oldBoundary, zero) || !S.equal(newBoundary, zero)) revert Invalid();
    }

    function _advance(
        V.Transition[] calldata children,
        bytes32[] memory childDigests,
        A.AggregateTransition memory aggregate,
        bytes memory aggregateValues
    ) private {
        bool wasInitialized = initialized;
        acceptedHead = aggregate.successor;
        acceptedHeight = aggregate.lastHeight;
        acceptedEpoch = aggregate.epoch;
        acceptedRoot = aggregate.postRoot;
        acceptedVersion = aggregate.postVersion;
        acceptedBoundary = aggregate.newBoundary;
        lastAnchor = aggregate.anchorBlock;

        for (uint256 index; index < children.length; ++index) {
            V.Transition calldata child = children[index];
            outboxRoot[child.height] = child.outboxRoot;
            outboxCount[child.height] = child.outboxCount;
            emit HeadAccepted(child.height, childDigests[index], child.daCommitment);
        }

        // A single queue consume credits each reservation in the contiguous
        // aggregate span exactly once.  Reverts here roll outbox and head
        // assignments back with the entire transaction.
        QUEUE.consume(aggregate.forcedFrom, aggregate.forcedTo, aggregate.forcedAccTo, msg.sender);

        if (!wasInitialized) {
            initialized = true;
            emit Initialized(aggregate.lastHeight, aggregate.successor, aggregate.postRoot, aggregate.postVersion);
        }
        emit AggregateAccepted(
            aggregate.firstHeight,
            aggregate.lastHeight,
            aggregate.successor,
            aggregate.childCount,
            sha256(aggregateValues)
        );
    }

    function _childVk() private view returns (uint32[8] memory words) {
        words = childVk;
    }

    function _validateChildVk(uint32[8] memory words) private pure {
        bool nonzero;
        for (uint256 index; index < words.length; ++index) {
            if (words[index] >= KOALABEAR_MODULUS) revert Invalid();
            if (words[index] != 0) nonzero = true;
        }
        if (!nonzero) revert Invalid();
    }
}
