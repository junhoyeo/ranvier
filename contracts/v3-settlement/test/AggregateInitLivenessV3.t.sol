// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {ForcedQueueV3} from "../src/ForcedQueueV3.sol";
import {NativePublicationInboxV3} from "../src/NativePublicationInboxV3.sol";
import {AggregateAdmissionV3} from "../src/AggregateAdmissionV3.sol";
import {AggregateComposerV3} from "../src/AggregateComposerV3.sol";
import {V3Transition as V} from "tao-proof/src/V3Transition.sol";
import {TaoProofStatement as S} from "tao-proof/src/TaoProofStatement.sol";
import {
    AggregateBalanceMock,
    AggregateMappingMock,
    AggregateTestVault,
    AggregateTransferMock,
    AggregateVerifierMock,
    AggregateVm
} from "./AggregateNativeAtomicVaultV3.t.sol";

interface InitVm {
    function snapshotState() external returns (uint256);
    function revertToState(uint256) external returns (bool);
}

/// @notice Bind liveness, the existential-deposit reserve and deposit maturity on
/// the shared aggregate vault. Its exit resolver, verifier and native precompiles
/// are mocked; these tests do not verify proofs, native payouts or finality.
contract AggregateInitLivenessV3Test {
    AggregateVm private constant VM = AggregateVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    InitVm private constant FORK = InitVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address private constant SUBMITTER = address(0x123);
    bytes4 private immutable INVALID = AggregateAdmissionV3.Invalid.selector;
    bytes4 private constant ERROR_STRING = 0x08c379a0;
    bytes private constant ENVELOPE = hex"e1";
    /// About 1.9 years of 12-second blocks after the deployment block.
    uint256 private constant LATE = 5_000_000;

    AggregateTestVault private vault;
    AggregateVerifierMock private verifier;
    AggregateComposerV3 private composer;

    function setUp() public {
        VM.chainId(42);
        VM.roll(100);
        VM.etch(address(0x80c), address(new AggregateMappingMock()).code);
        VM.etch(address(0x80e), address(new AggregateBalanceMock()).code);
        VM.etch(address(0x800), address(new AggregateTransferMock()).code);

        verifier = new AggregateVerifierMock();
        composer = new AggregateComposerV3();
        uint32[8] memory childVk;
        childVk[0] = 1;
        VM.deal(address(this), 100 ether);
        vault = new AggregateTestVault{value: 1e9}(
            AggregateAdmissionV3.QueueConfig(1, 1, 1, 1, 100, 100, 10, 100, 100, 1, 16),
            address(verifier),
            childVk,
            address(composer)
        );
    }

    // ------------------------------------------------------------------ init liveness

    /// A bind that fails at an early height leaves nothing behind. Waiting does
    /// not close the bind window, open intake or release the existential
    /// reserve. A fresh bind at a much later height still initializes the vault,
    /// and intake opens with it.
    function testEarlyBindFailureDoesNotTrapAFreshBindAtAMuchLaterHeight() public {
        V.Transition memory early = _bindAt(block.number - 1);
        (bool ok, bytes4 reason) = _try(early, hex"01");
        require(!ok && reason == ERROR_STRING, "failing proof was not the rejection");
        _requireUnbound();

        VM.roll(LATE);
        _requireUnbound();
        _requireIntakeClosed();
        // Its age alone rejects the early bind now: the window test below pins
        // the exact bound, and a fresh anchor is accepted in this same state.
        (ok, reason) = _try(early, bytes(""));
        require(!ok && reason == INVALID, "bind with an expired anchor accepted");
        _requireUnbound();

        V.Transition memory fresh = _bindAt(LATE - 1);
        _submitOne(fresh);
        require(
            vault.initialized() && vault.admissionOpen() && vault.acceptedHeight() == 1
                && vault.acceptedHead() == V.digest(fresh) && vault.lastAnchor() == LATE - 1,
            "fresh bind did not initialize"
        );
        require(vault.INBOX().count() == 0 && vault.QUEUE().tail() == 0, "bind created intake records");
        _requireOnlyEd();

        // The calls that were closed before the bind now succeed.
        _deposit(address(0x111), 10);
        vault.QUEUE().enqueue{value: 3}(hex"11");
        require(
            vault.INBOX().count() == 1 && vault.QUEUE().tail() == 1 && address(vault).balance == _ed() + 10e9,
            "intake did not open with the bind"
        );
    }

    /// The anchor must lie in [block.number - MAX_ANCHOR_AGE, block.number - 1].
    function testBindAnchorWindowIsExactAtBothEnds() public {
        VM.roll(300);
        uint256 oldest = block.number - vault.MAX_ANCHOR_AGE();
        _requireRejected(_bindAt(block.number), "anchor at the current block accepted");
        _requireRejected(_bindAt(block.number + 1), "anchor in the future accepted");
        _requireRejected(_bindAt(oldest - 1), "anchor one block past the window accepted");
        _requireUnbound();

        _submitOne(_bindAt(oldest));
        require(vault.initialized() && vault.lastAnchor() == oldest, "oldest anchor inside the window rejected");
    }

    /// An accepted anchor is a floor for every later aggregate, and the floor
    /// itself may be used again.
    function testAcceptedAnchorNeverMovesBackwardsButMayRepeat() public {
        VM.roll(300);
        _submitOne(_bindAt(299));
        VM.roll(310);
        _requireRejected(_childAt(bytes32(uint256(0xc1)), 298), "anchor before the accepted anchor accepted");
        _submitOne(_childAt(bytes32(uint256(0xc1)), 299));

        VM.roll(320);
        _submitOne(_childAt(bytes32(uint256(0xc2)), 309));
        require(vault.lastAnchor() == 309, "accepted anchor not recorded");
        _requireRejected(_childAt(bytes32(uint256(0xc3)), 308), "anchor one block below the floor accepted");
        _requireRejected(_childAt(bytes32(uint256(0xc3)), 299), "anchor at the earlier floor accepted");
        _submitOne(_childAt(bytes32(uint256(0xc3)), 309));
        require(vault.lastAnchor() == 309 && vault.acceptedHeight() == 4, "repeated anchor rejected");
    }

    // ------------------------------------------------------------------ ED reserve

    /// Characterizes the open #290 gap: before the bind there is no escape, so
    /// the ED stays in the vault however long the bind is delayed. A recovery
    /// design has to change this test on purpose.
    function testNoEscapeBeforeBindHoweverLongTheBindIsDelayed() public {
        bytes memory trigger = abi.encodeCall(vault.triggerEscape, ());
        VM.roll(block.number + vault.EXPIRY_WINDOW() + 1);
        require(!_call(address(vault), 0, trigger), "escape one expiry window after deployment");
        VM.roll(LATE);
        require(!_call(address(vault), 0, trigger), "escape at a much later height");
        require(!vault.escaped() && !vault.QUEUE().closed(), "pre-bind phase escaped");
        _requireUnbound();
    }

    /// The two mock payouts use all deposit principal, leaving the ED balance
    /// unchanged through a subsequent escape.
    function testEdRemainsAfterPrincipalPayoutsAndEscape() public {
        _bind();
        _deposit(address(0x111), 10);
        VM.roll(103);

        V.Transition memory child = _consuming(bytes32(uint256(0xc1)), 102, 1);
        child.newBoundary.supply = 0;
        child.newBoundary.issuedWithdrawals = 10;
        S.Obligation[] memory leaves = new S.Obligation[](2);
        leaves[0] = S.Obligation(vault.instance(), 0, 2, 0, bytes32(uint256(20)), 0, 6, bytes32(uint256(0x777)));
        leaves[1] = S.Obligation(vault.instance(), 0, 2, 1, bytes32(uint256(21)), 0, 4, bytes32(uint256(0x888)));
        child.outboxCount = 2;
        child.outboxRoot = S.outboxRoot(leaves);
        _submitOne(child);

        vault.claimOutbox(leaves[0], S.siblingsOf(leaves, 0));
        vault.claimOutbox(leaves[1], S.siblingsOf(leaves, 1));
        require(
            vault.paidWithdrawals() == 10 && address(0x777).balance == 6e9 && address(0x888).balance == 4e9,
            "principal not paid out"
        );
        _requireOnlyEd();
        require(!_claims(leaves[0], S.siblingsOf(leaves, 0)), "paid leaf claimed again");

        _escape();
        require(vault.frozenSupply() == 0, "escape froze a nonzero supply");
        bytes32 account = bytes32(uint256(1));
        bytes memory escapeClaim = abi.encodeCall(vault.claimEscape, (account, abi.encode(account, uint64(4))));
        require(!_call(address(vault), 0, escapeClaim), "escape paid with nothing frozen");
        _requireOnlyEd();
    }

    // ------------------------------------------------------------------ deposit maturity

    /// An anchor before the maturity delay has no eligible prefix; a submission
    /// with no consumed deposits must still be possible.
    function testAnchorBeforeMaturityKeepsTheEmptyPrefixEligible() public {
        // At block 100, anchor 1 is still inside the configured anchor window.
        _submitOne(_bindAt(1));
        _deposit(address(0x111), 10);
        _requireRejected(_consuming(bytes32(uint256(0xc1)), 1, 1), "immature first record accepted");
        _submitOne(_consuming(bytes32(uint256(0xc1)), 1, 0));
        require(vault.acceptedHeight() == 2 && vault.INBOX().count() == 1, "empty prefix rejected");
    }

    /// A record is consumable once the aggregate's anchor is two blocks past the
    /// record's block, and from then on it must be consumed. The submission block
    /// is far later than both anchors, so the anchor, not the block, decides.
    function testDepositBecomesConsumableExactlyTwoBlocksAfterItsRecordBlock() public {
        _bind();
        require(vault.INBOX().maturity() == 2, "maturity changed: update the boundary expectations");
        VM.roll(110);
        _deposit(address(0x111), 10);
        require(vault.INBOX().prefixHeight(1) == 110, "unexpected record block");
        VM.roll(200);

        bytes32 root = bytes32(uint256(0xc1));
        _requireRejected(_consuming(root, 111, 1), "deposit consumed one block before maturity");
        _requireRejected(_consuming(root, 112, 0), "matured deposit skipped");
        require(vault.acceptedHeight() == 1 && vault.lastAnchor() == 99, "rejected batch moved the head");

        _submitOne(_consuming(root, 111, 0));
        _submitOne(_consuming(root, 112, 1));
        (uint64 consumed,, uint128 consumedRao, uint128 supply,,,,,) = vault.acceptedBoundary();
        require(consumed == 1 && consumedRao == 10 && supply == 10 && vault.lastAnchor() == 112, "deposit not consumed");
    }

    /// Four records at heights 110, 110, 111 and 113, consumed across aggregates
    /// whose anchors rise one block at a time: each anchor admits exactly the
    /// records at or below anchor - 2, no more and no fewer.
    function testMaturityTracksEachRecordHeightAcrossAcceptedAnchors() public {
        _bind();
        VM.roll(110);
        _deposit(address(0x111), 10);
        _deposit(address(0x111), 10);
        VM.roll(111);
        _deposit(address(0x111), 10);
        VM.roll(113);
        _deposit(address(0x111), 10);
        VM.roll(150);

        bytes32 root = bytes32(uint256(0xd1));
        _requireRejected(_consuming(root, 111, 1), "anchor 111 admits nothing");

        root = bytes32(uint256(0xd2));
        _requireRejected(_consuming(root, 112, 3), "anchor 112 admits the record at 111");
        _requireRejected(_consuming(root, 112, 1), "anchor 112 allowed a partial prefix");
        _submitOne(_consuming(root, 112, 2));

        root = bytes32(uint256(0xd3));
        _requireRejected(_consuming(root, 113, 4), "anchor 113 admits the record at 113");
        _requireRejected(_consuming(root, 113, 2), "anchor 113 allowed skipping the record at 111");
        _submitOne(_consuming(root, 113, 3));

        root = bytes32(uint256(0xd4));
        _requireRejected(_consuming(root, 114, 4), "anchor 114 admits the record at 113");
        _submitOne(_consuming(root, 114, 3));

        root = bytes32(uint256(0xd5));
        _requireRejected(_consuming(root, 115, 3), "anchor 115 allowed skipping the record at 113");
        _submitOne(_consuming(root, 115, 4));
        (uint64 consumed,, uint128 consumedRao,,,,,,) = vault.acceptedBoundary();
        require(consumed == 4 && consumedRao == 40 && vault.lastAnchor() == 115, "records not consumed");
    }

    /// Replay the same synthetic batch with the same deposit recorded at four
    /// different heights. Each replay uses the executing inbox's record height.
    function testBatchPreparedOnOneForkIsRejectedWhenTheDepositLandsLaterOnAnother() public {
        _bind();
        uint256 ancestor = FORK.snapshotState();

        VM.roll(110);
        _deposit(address(0x111), 10);
        V.Transition memory batch = _consuming(bytes32(uint256(0xc1)), 112, 1);
        uint256 cutoff = batch.anchorBlock - vault.INBOX().maturity();
        require(FORK.revertToState(ancestor), "revert to the common ancestor");

        uint256[4] memory landing = [uint256(109), 110, 111, 113];
        for (uint256 index; index < landing.length; ++index) {
            VM.roll(landing[index]);
            _deposit(address(0x111), 10);
            VM.roll(150);
            (bool ok, bytes4 reason) = _try(batch, bytes(""));
            if (landing[index] <= cutoff) {
                require(ok && vault.acceptedHeight() == 2, "batch rejected on a fork where its deposit is mature");
            } else {
                require(
                    !ok && reason == INVALID && vault.acceptedHeight() == 1,
                    "batch accepted before its deposit matured on this fork"
                );
            }
            require(FORK.revertToState(ancestor), "revert to the common ancestor");
        }
    }

    // ------------------------------------------------------------------ helpers

    function _ed() private view returns (uint256) {
        return uint256(vault.ED_RESERVE()) * 1e9;
    }

    /// The vault holds exactly the ED reserve and the inbox nothing; the queue
    /// holds only the fees of its own entries.
    function _requireOnlyEd() private view {
        require(
            address(vault).balance == _ed() && address(vault.INBOX()).balance == 0
                && address(vault.QUEUE()).balance == vault.QUEUE().feeBalance(),
            "native balance is not exactly the ED reserve"
        );
    }

    function _requireUnbound() private view {
        S.TaoBoundary memory zero;
        require(
            !vault.initialized() && !vault.admissionOpen() && !vault.escaped() && vault.acceptedHeight() == 0
                && vault.acceptedHead() == bytes32(0) && vault.acceptedRoot() == vault.genesisRoot()
                && vault.acceptedVersion() == vault.genesisVersion() && vault.lastAnchor() == 0
                && S.equal(_accepted(), zero) && vault.QUEUE().cursor() == 0 && vault.QUEUE().tail() == 0
                && vault.INBOX().count() == 0 && vault.QUEUE().feeCredit(SUBMITTER) == 0,
            "unbound state changed"
        );
        _requireOnlyEd();
    }

    function _requireIntakeClosed() private {
        address inbox = address(vault.INBOX());
        address queue = address(vault.QUEUE());
        address depositor = address(0x111);
        VM.deal(depositor, 2e9);
        VM.prank(depositor);
        (bool deposited,) =
            inbox.call{value: 2e9}(abi.encodeCall(NativePublicationInboxV3.append, (bytes32(uint256(7)))));
        (bool queued,) = queue.call{value: 3}(abi.encodeCall(ForcedQueueV3.enqueue, (hex"11")));
        require(
            !deposited && !queued && depositor.balance == 2e9 && inbox.balance == 0 && queue.balance == 0
                && !vault.admissionOpen(),
            "pre-bind intake open"
        );
    }

    function _escape() private {
        vault.QUEUE().enqueue{value: 3}(hex"11");
        VM.roll(block.number + vault.EXPIRY_WINDOW() + 1);
        vault.triggerEscape();
        require(vault.escaped(), "escape not triggered");
    }

    function _bind() private {
        _submitOne(_bindAt(block.number - 1));
    }

    function _bindAt(uint256 anchor) private view returns (V.Transition memory t) {
        t = _childAt(bytes32(uint256(0xb1)), anchor);
        t.inputCount = 1;
        t.keptCount = 1;
        t.postVersion = t.preVersion + 1;
    }

    /// A child on top of the accepted head that consumes the inbox prefix of
    /// `count` records, or none when `count` equals the accepted count.
    function _consuming(bytes32 postRoot, uint256 anchor, uint64 count) private view returns (V.Transition memory t) {
        t = _childAt(postRoot, anchor);
        if (count != t.oldBoundary.depositsCount) {
            (bytes32 digest, uint128 total) = vault.INBOX().prefix(count);
            t.newBoundary.depositsCount = count;
            t.newBoundary.depositsDigest = digest;
            t.newBoundary.depositsCumulative = total;
            t.newBoundary.supply = t.oldBoundary.supply + (total - t.oldBoundary.depositsCumulative);
        }
    }

    function _childAt(bytes32 postRoot, uint256 anchor) private view returns (V.Transition memory t) {
        t.chainId = block.chainid;
        t.vault = address(vault);
        t.queue = address(vault.QUEUE());
        t.instance = vault.instance();
        t.executionSpecDigest = vault.executionSpecHash();
        t.predecessor = vault.acceptedHead();
        t.height = vault.acceptedHeight() + 1;
        t.epoch = vault.acceptedEpoch();
        t.preRoot = vault.acceptedRoot();
        t.preVersion = vault.acceptedVersion();
        t.postRoot = postRoot;
        t.postVersion = t.preVersion;
        t.daCommitment =
            keccak256(abi.encodePacked("ranvier/da-envelope/v1", bytes1(0), uint64(ENVELOPE.length), ENVELOPE));
        t.anchorBlock = anchor;
        t.forcedFrom = vault.QUEUE().cursor();
        t.forcedTo = t.forcedFrom;
        (t.forcedAccTo,,,) = vault.QUEUE().checkpoints(t.forcedTo);
        t.alphaEffects = vault.ALPHA_EMPTY();
        t.oldBoundary = _accepted();
        t.newBoundary = _accepted();
    }

    function _accepted() private view returns (S.TaoBoundary memory b) {
        (
            b.depositsCount,
            b.depositsDigest,
            b.depositsCumulative,
            b.supply,
            b.issuedWithdrawals,
            b.issuedDepositRefunds,
            b.feeAccountTransferred,
            b.escrowDeposited,
            b.escrowRefunded
        ) = vault.acceptedBoundary();
    }

    function _batch(V.Transition memory child)
        private
        pure
        returns (V.Transition[] memory children, bytes[] memory envelopes)
    {
        children = new V.Transition[](1);
        envelopes = new bytes[](1);
        children[0] = child;
        envelopes[0] = ENVELOPE;
    }

    function _submitOne(V.Transition memory child) private {
        (V.Transition[] memory children, bytes[] memory envelopes) = _batch(child);
        VM.prank(SUBMITTER, SUBMITTER);
        vault.submitAggregateV3(children, envelopes, bytes(""));
    }

    function _try(V.Transition memory child, bytes memory proof) private returns (bool ok, bytes4 reason) {
        (V.Transition[] memory children, bytes[] memory envelopes) = _batch(child);
        VM.prank(SUBMITTER, SUBMITTER);
        bytes memory returned;
        (ok, returned) = address(vault).call(abi.encodeCall(vault.submitAggregateV3, (children, envelopes, proof)));
        if (returned.length >= 4) reason = bytes4(returned);
    }

    function _requireRejected(V.Transition memory child, string memory message) private {
        (bool ok, bytes4 reason) = _try(child, bytes(""));
        require(!ok && reason == INVALID, message);
    }

    function _claims(S.Obligation memory leaf, bytes32[] memory siblings) private returns (bool) {
        return _call(address(vault), 0, abi.encodeCall(vault.claimOutbox, (leaf, siblings)));
    }

    function _call(address target, uint256 value, bytes memory data) private returns (bool ok) {
        (ok,) = target.call{value: value}(data);
    }

    function _deposit(address depositor, uint64 rao) private {
        // Resolve the inbox before the prank so the depositor makes the append.
        address inbox = address(vault.INBOX());
        VM.deal(depositor, uint256(rao) * 1e9);
        VM.prank(depositor);
        (bool ok,) = inbox.call{value: uint256(rao) * 1e9}(
            abi.encodeCall(NativePublicationInboxV3.append, (bytes32(uint256(7))))
        );
        require(ok, "deposit append failed");
    }
}
