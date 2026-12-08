// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {TaoProofStatement as S} from "../src/TaoProofStatement.sol";
import {V3Aggregate as A} from "../src/V3Aggregate.sol";
import {V3Transition as V} from "../src/V3Transition.sol";

interface VmV3Aggregate {
    function readFileBinary(string calldata path) external view returns (bytes memory);
}

contract V3AggregateHarness {
    function compose(uint32[8] calldata childVk, V.Transition[] calldata children)
        external
        pure
        returns (bytes memory)
    {
        uint32[8] memory vk = childVk;
        V.Transition[] memory copied = children;
        return A.encode(A.compose(vk, copied));
    }
}

contract V3AggregateTest {
    VmV3Aggregate private constant VM = VmV3Aggregate(address(uint160(uint256(keccak256("hevm cheat code")))));
    V3AggregateHarness private immutable harness = new V3AggregateHarness();
    bytes32 private constant ALPHA_EMPTY = 0x62a55f8885b504f931cde06ce0d7a89bcbeb7312aa25022c052acaf7cf337fa7;

    function d(uint256 value) private pure returns (bytes32) {
        return bytes32(value);
    }

    function boundary() private pure returns (S.TaoBoundary memory) {
        return S.TaoBoundary({
            depositsCount: 0,
            depositsDigest: bytes32(0),
            depositsCumulative: 0,
            supply: 100,
            issuedWithdrawals: 0,
            issuedDepositRefunds: 0,
            feeAccountTransferred: 0,
            escrowDeposited: 0,
            escrowRefunded: 0
        });
    }

    function vk() private pure returns (uint32[8] memory words) {
        words[0] = 0x01020304;
        words[1] = 0x11223344;
        words[2] = 0x55667788;
        words[3] = 0x19aabbcc;
        words[4] = 0x5deeff00;
        words[5] = 0x0badf00d;
        words[6] = 0x6eedbeef;
        words[7] = 0x5eadbeef;
    }

    function child(
        uint64 height,
        bytes32 predecessor,
        bytes32 preRoot,
        uint64 preVersion,
        bytes32 postRoot,
        uint64 kept,
        uint256 forcedFrom,
        uint256 forcedTo,
        bytes32 forcedAccTo,
        uint64 outboxCount,
        bytes32 outboxRoot,
        uint128 gasUsed,
        uint128 provingCost,
        uint256 tag
    ) private pure returns (V.Transition memory t) {
        t.chainId = 42;
        t.vault = address(0x1111111111111111111111111111111111111111);
        t.queue = address(0x2222222222222222222222222222222222222222);
        t.instance = d(1000);
        t.executionSpecDigest = d(1001);
        t.predecessor = predecessor;
        t.height = height;
        t.epoch = 7;
        t.mode = 0;
        t.preRoot = preRoot;
        t.preVersion = preVersion;
        t.postRoot = postRoot;
        t.postVersion = preVersion + kept;
        t.inputCount = kept + 2;
        t.keptCount = kept;
        t.outputsSha3_256 = d(1100 + tag);
        t.daCommitment = d(1200 + tag);
        t.forcedFrom = forcedFrom;
        t.forcedTo = forcedTo;
        t.anchorBlock = 900;
        t.forcedAccTo = forcedAccTo;
        t.oldBoundary = boundary();
        t.newBoundary = boundary();
        t.outboxCount = outboxCount;
        t.outboxRoot = outboxRoot;
        t.alphaEffects = ALPHA_EMPTY;
        t.gasUsedTotal = gasUsed;
        t.provingCostTotal = provingCost;
    }

    /// This vector is intentionally asymmetric across every foldable child
    /// field. Mode zero may legitimately consume a non-empty forced prefix.
    function children() private pure returns (V.Transition[] memory rows) {
        rows = new V.Transition[](2);
        rows[0] = child(41, d(1), d(2), 17, d(3), 2, 10, 13, d(4), 1, d(5), 41, 43, 0);
        rows[1] = child(42, V.digest(rows[0]), d(3), 19, d(6), 3, 13, 18, d(7), 0, bytes32(0), 47, 53, 1);
    }

    function compose() private pure returns (A.AggregateTransition memory) {
        return A.compose(vk(), children());
    }

    function testComposeFixedWidthAndEndpointSemantics() public pure {
        V.Transition[] memory rows = children();
        A.AggregateTransition memory aggregate = A.compose(vk(), rows);
        bytes memory encoded = A.encode(aggregate);

        require(encoded.length == 1041, "length");
        require(aggregate.childCount == 2, "count");
        require(aggregate.firstHeight == 41 && aggregate.lastHeight == 42, "heights");
        require(aggregate.inputCount == 9 && aggregate.keptCount == 5, "counts");
        require(aggregate.gasUsedTotal == 88 && aggregate.provingCostTotal == 96, "totals");
        require(aggregate.forcedFrom == 10 && aggregate.forcedTo == 18, "forced range");
        require(aggregate.successor == V.digest(rows[1]), "last child successor");
        require(aggregate.successor != A.digest(aggregate), "aggregate digest used as successor");
        require(aggregate.postRoot == rows[1].postRoot && aggregate.postVersion == rows[1].postVersion, "last endpoint");
        require(aggregate.outboxesDigest != bytes32(0) && aggregate.daDigest != bytes32(0), "missing descriptors");
    }

    function testIndependentPythonAggregateVector() public view {
        A.AggregateTransition memory aggregate = compose();
        bytes memory actual = A.encode(aggregate);
        bytes memory expected = VM.readFileBinary("test/vectors/v3-aggregate.bin");

        require(actual.length == 1041 && keccak256(actual) == keccak256(expected), "aggregate vector mismatch");
        require(
            A.digest(aggregate) == 0xb4b7a79bc8d94b3c7befe6e3951a5f1a3be41ccf8d8a65d128b2eb0650edb471,
            "aggregate digest mismatch"
        );
    }

    function testExactOrderedDescriptorPreimages() public pure {
        V.Transition[] memory rows = children();
        uint32[8] memory words = vk();
        A.AggregateTransition memory aggregate = A.compose(words, rows);

        bytes32 firstDigest = V.digest(rows[0]);
        bytes32 secondDigest = V.digest(rows[1]);
        bytes32 expectedChildren = sha256(
            abi.encodePacked(
                "ranvier/v3/aggregate/children/v1",
                bytes1(0),
                words[0],
                words[1],
                words[2],
                words[3],
                words[4],
                words[5],
                words[6],
                words[7],
                uint64(2),
                uint64(0),
                firstDigest,
                uint64(1),
                secondDigest
            )
        );
        bytes32 expectedOutboxes = sha256(
            abi.encodePacked(
                "ranvier/v3/aggregate/outboxes/v1",
                bytes1(0),
                uint64(2),
                uint64(0),
                rows[0].height,
                rows[0].outboxCount,
                rows[0].outboxRoot,
                uint64(1),
                rows[1].height,
                rows[1].outboxCount,
                rows[1].outboxRoot
            )
        );
        bytes32 expectedDa = sha256(
            abi.encodePacked(
                "ranvier/v3/aggregate/da/v1",
                bytes1(0),
                uint64(2),
                uint64(0),
                rows[0].height,
                rows[0].daCommitment,
                uint64(1),
                rows[1].height,
                rows[1].daCommitment
            )
        );
        bytes32 expectedOutputs = sha256(
            abi.encodePacked(
                "ranvier/v3/aggregate/outputs/v1",
                bytes1(0),
                uint64(2),
                uint64(0),
                rows[0].outputsSha3_256,
                uint64(1),
                rows[1].outputsSha3_256
            )
        );
        bytes32 expectedAlpha = sha256(
            abi.encodePacked(
                "ranvier/v3/aggregate/alpha-effects/v1",
                bytes1(0),
                uint64(2),
                uint64(0),
                rows[0].alphaEffects,
                uint64(1),
                rows[1].alphaEffects
            )
        );
        bytes32 expectedForced = sha256(
            abi.encodePacked(
                "ranvier/v3/aggregate/forced-checkpoints/v1",
                bytes1(0),
                uint64(2),
                uint64(0),
                rows[0].forcedTo,
                rows[0].forcedAccTo,
                uint64(1),
                rows[1].forcedTo,
                rows[1].forcedAccTo
            )
        );

        require(aggregate.childrenDigest == expectedChildren, "children descriptor");
        require(aggregate.outboxesDigest == expectedOutboxes, "outboxes descriptor");
        require(aggregate.daDigest == expectedDa, "DA descriptor");
        require(aggregate.outputsDigest == expectedOutputs, "outputs descriptor");
        require(aggregate.alphaEffectsDigest == expectedAlpha, "alpha descriptor");
        require(aggregate.forcedCheckpointsDigest == expectedForced, "forced checkpoint descriptor");
    }

    function testEveryDescriptorAndVkIsBound() public {
        A.AggregateTransition memory baseline = compose();
        V.Transition[] memory rows = children();

        rows[1].daCommitment = d(2001);
        A.AggregateTransition memory changed = A.compose(vk(), rows);
        require(
            changed.daDigest != baseline.daDigest && changed.childrenDigest != baseline.childrenDigest, "DA unbound"
        );

        rows = children();
        rows[1].outboxCount = 1;
        rows[1].outboxRoot = d(2002);
        changed = A.compose(vk(), rows);
        require(changed.outboxesDigest != baseline.outboxesDigest, "outbox unbound");

        rows = children();
        rows[1].outputsSha3_256 = d(2003);
        changed = A.compose(vk(), rows);
        require(changed.outputsDigest != baseline.outputsDigest, "outputs unbound");

        rows = children();
        rows[1].alphaEffects = d(2004);
        expectRevert(vk(), rows, A.AlphaEffectsMismatch.selector);

        rows = children();
        rows[1].forcedAccTo = d(2005);
        changed = A.compose(vk(), rows);
        require(changed.forcedCheckpointsDigest != baseline.forcedCheckpointsDigest, "forced checkpoint unbound");

        uint32[8] memory changedVk = vk();
        changedVk[7] ^= 1;
        changed = A.compose(changedVk, children());
        require(changed.childrenDigest != baseline.childrenDigest, "VK unbound");
    }

    function testRejectsEmptyAndOverCapacity() public {
        V.Transition[] memory empty = new V.Transition[](0);
        expectRevert(vk(), empty, A.EmptyChildren.selector);

        V.Transition[] memory tooMany = new V.Transition[](65);
        expectRevert(vk(), tooMany, A.TooManyChildren.selector);
    }

    function testRejectsNonCanonicalChildVkWordsAndZeroPlaceholder() public {
        for (uint256 index; index < 8; ++index) {
            uint32[8] memory invalid = vk();
            invalid[index] = 0x7f000001;
            expectRevert(invalid, children(), A.NonCanonicalChildVk.selector);
        }

        uint32[8] memory zero;
        expectRevert(zero, children(), A.ZeroChildVk.selector);
    }

    function testRejectsInvalidChildAndBoundaryRules() public {
        V.Transition[] memory rows = children();
        rows[0].mode = 1;
        expectRevert(vk(), rows, A.UnknownMode.selector);

        rows = children();
        rows[0].forcedFrom = rows[0].forcedTo + 1;
        expectRevert(vk(), rows, A.ForcedRangeDecreases.selector);

        rows = children();
        rows[0].keptCount = rows[0].inputCount + 1;
        expectRevert(vk(), rows, A.KeptExceedsInput.selector);

        rows = children();
        rows[0].postVersion += 1;
        expectRevert(vk(), rows, A.PostVersionMismatch.selector);

        rows = children();
        rows[0].outboxCount = 0;
        expectRevert(vk(), rows, A.OutboxInvariant.selector);

        rows = children();
        rows[0].newBoundary.issuedDepositRefunds = 1;
        expectRevert(vk(), rows, A.RefundExceedsConsumed.selector);

        rows = children();
        rows[0].newBoundary.supply = 99;
        expectRevert(vk(), rows, A.SupplyInvariant.selector);

        rows = children();
        rows[0].newBoundary.escrowRefunded = 1;
        expectRevert(vk(), rows, A.EscrowInvariant.selector);

        rows = children();
        rows[0].postRoot = rows[0].preRoot;
        rows[0].forcedTo = rows[0].forcedFrom;
        expectRevert(vk(), rows, A.NoProgress.selector);
    }

    function testRejectsSupplyAdditionOverflowBeforeRefund() public {
        V.Transition[] memory base = children();
        V.Transition[] memory single = new V.Transition[](1);
        single[0] = base[0];
        single[0].oldBoundary = S.TaoBoundary({
            depositsCount: 0,
            depositsDigest: bytes32(0),
            depositsCumulative: 0,
            supply: type(uint128).max,
            issuedWithdrawals: 0,
            issuedDepositRefunds: 0,
            feeAccountTransferred: 0,
            escrowDeposited: 0,
            escrowRefunded: 0
        });
        single[0].newBoundary = S.TaoBoundary({
            depositsCount: 0,
            depositsDigest: bytes32(0),
            depositsCumulative: 1,
            supply: type(uint128).max,
            issuedWithdrawals: 0,
            issuedDepositRefunds: 1,
            feeAccountTransferred: 0,
            escrowDeposited: 0,
            escrowRefunded: 0
        });

        // Admission uses `(oldSupply + consumed) - refunds`, so the checked
        // intermediate addition must reject even though the final value fits.
        expectRevert(vk(), single, A.SupplyInvariant.selector);
    }

    function testRejectsBrokenOrderingAndCheckedAccounting() public {
        V.Transition[] memory rows = children();
        rows[1].predecessor = d(3001);
        expectRevert(vk(), rows, A.PredecessorMismatch.selector);

        rows = children();
        rows[1].height += 1;
        expectRevert(vk(), rows, A.HeightDiscontinuity.selector);

        rows = children();
        rows[1].oldBoundary.supply += 1;
        rows[1].newBoundary.supply += 1;
        expectRevert(vk(), rows, A.StateBoundaryMismatch.selector);

        rows = children();
        rows[1].forcedFrom += 1;
        expectRevert(vk(), rows, A.ForcedContinuityMismatch.selector);

        rows = children();
        rows[1].anchorBlock += 1;
        expectRevert(vk(), rows, A.ContextMismatch.selector);

        rows = children();
        rows[0].inputCount = type(uint64).max;
        rows[1].inputCount = rows[1].keptCount;
        rows[1].predecessor = V.digest(rows[0]);
        expectRevert(vk(), rows, A.AccountingOverflow.selector);
    }

    function testAllowsCumulativeEscrowRefundAboveCurrentFeeDelta() public pure {
        V.Transition[] memory rows = children();
        S.TaoBoundary memory oldBoundary = boundary();
        S.TaoBoundary memory newBoundary = boundary();
        oldBoundary.feeAccountTransferred = 1000;
        oldBoundary.escrowDeposited = 1000;
        newBoundary.feeAccountTransferred = 1001;
        newBoundary.escrowDeposited = 1000;
        newBoundary.escrowRefunded = 500;

        rows[0].oldBoundary = oldBoundary;
        rows[0].newBoundary = newBoundary;
        rows[1].oldBoundary = rows[0].newBoundary;
        rows[1].newBoundary = rows[0].newBoundary;
        rows[1].predecessor = V.digest(rows[0]);

        A.AggregateTransition memory aggregate = A.compose(vk(), rows);
        require(aggregate.newBoundary.supply == 100, "supply changed");
        require(
            newBoundary.escrowRefunded - oldBoundary.escrowRefunded
                > newBoundary.feeAccountTransferred - oldBoundary.feeAccountTransferred,
            "not a delta regression"
        );
        require(aggregate.newBoundary.escrowRefunded == 500, "refund endpoint");
    }

    function expectRevert(uint32[8] memory words, V.Transition[] memory rows, bytes4 expected) private {
        (bool ok, bytes memory returned) =
            address(harness).call(abi.encodeCall(V3AggregateHarness.compose, (words, rows)));
        require(!ok && returned.length >= 4 && selector(returned) == expected, "unexpected error");
    }

    function selector(bytes memory returned) private pure returns (bytes4 value) {
        assembly ("memory-safe") {
            value := mload(add(returned, 32))
        }
    }
}
