// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.28;

import {ForcedQueueAcceptanceV3} from "../src/ForcedQueueAcceptanceV3.sol";
import {ForcedQueueV3} from "../src/ForcedQueueV3.sol";

interface AcceptanceVm {
    function prank(address msgSender, address txOrigin) external;
    function etch(address target, bytes calldata code) external;
    function roll(uint256) external;
    function deal(address, uint256) external;
}

// Test-only verifier: binds exact derived values, but provides no proof security.
contract TestAcceptance is ForcedQueueAcceptanceV3 {
    constructor() ForcedQueueAcceptanceV3(QueueConfig(10, 2, 1, 1, 10000, 10000, 100, 10000, 10000, 1), 2, 10, 5, 4) {}
    function _verifyAcceptance(bytes memory values, bytes calldata proof) internal pure override returns (bool) {
        return proof.length == 32 && keccak256(values) == bytes32(proof);
    }
    function accept(uint256 from, uint256 to, uint256 anchor, bytes calldata envelope, bytes calldata proof) external {
        _accept(from, to, anchor, envelope, proof);
    }
    function acceptThenFail(uint256 from, uint256 to, uint256 anchor, bytes calldata envelope, bytes calldata proof)
        external {
        _accept(from, to, anchor, envelope, proof);
        revert("settlement failed");
    }
}

contract ConfigurableAcceptance is ForcedQueueAcceptanceV3 {
    constructor(uint256 age, uint256 grace)
        ForcedQueueAcceptanceV3(QueueConfig(10, 2, 1, 1, 10000, 10000, 100, 10000, 10000, 1), 2, age, grace, 4) {}
    function _verifyAcceptance(bytes memory, bytes calldata) internal pure override returns (bool) { return false; }
}

contract AcceptanceForwarder {
    function forward(TestAcceptance target, uint256 from, uint256 to, uint256 anchor,
        bytes calldata data, bytes calldata proof) external {
        target.accept(from, to, anchor, data, proof);
    }
}

contract ForcedQueueAcceptanceV3Test {
    AcceptanceVm constant vm = AcceptanceVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    TestAcceptance v;
    ForcedQueueV3 q;
    receive() external payable {}
    function setUp() public { vm.deal(address(this), 1 ether); v = new TestAcceptance(); q = v.QUEUE(); }
    function add() internal { q.enqueue{value: 13}(hex"01"); }
    function proofFor(uint256 from, uint256 to, uint256 anchor, bytes memory da) internal view returns (bytes memory) {
        (bytes32 acc,,,) = q.checkpoints(to);
        bytes32 digest = keccak256(abi.encodePacked("ranvier/da-envelope/v1", bytes1(0), uint64(da.length), da));
        return abi.encodePacked(keccak256(abi.encode("ranvier/forced-acceptance/provisional/v3", block.chainid,
            address(v), address(q), from, to, anchor, acc, digest)));
    }
    function attempt(uint256 from, uint256 to, uint256 anchor, bytes memory da, bytes memory proof)
        internal returns (bool ok) {
        vm.prank(address(0x1234), address(0x1234));
        (ok,) = address(v).call(abi.encodeCall(v.accept, (from, to, anchor, da, proof)));
    }
    function accept(uint256 from, uint256 to, uint256 anchor) internal {
        bytes memory da = hex"abcd";
        bytes memory proof = proofFor(from, to, anchor, da);
        vm.prank(address(0x1234), address(0x1234));
        v.accept(from, to, anchor, da, proof);
    }
    function testNoPendingAndAnchorBoundaries() public {
        vm.roll(100);
        bytes memory da = hex"01";
        require(!attempt(0, 0, 100, da, proofFor(0, 0, 100, da)), "current anchor");
        require(!attempt(0, 0, 101, da, proofFor(0, 0, 101, da)), "future anchor");
        require(!attempt(0, 0, 89, da, proofFor(0, 0, 89, da)), "N plus one");
        accept(0, 0, 90); // age exactly N
        accept(0, 0, 95);
        require(!attempt(0, 0, 94, da, proofFor(0, 0, 94, da)), "regression within age");
        (bool ok,) = address(v).call(abi.encodeCall(v.triggerEscape, ()));
        require(!ok, "no pending");
    }
    function testDueBoundaryAndCountLimits() public {
        vm.roll(100); add(); add(); add();
        vm.roll(7300);
        require(q.dueAt(7299) == 0 && q.dueAt(7300) == 3, "due boundary");
        vm.roll(7301);
        bytes memory da = hex"01";
        require(!attempt(0, 1, 7300, da, proofFor(0, 1, 7300, da)), "n below m");
        require(!attempt(0, 3, 7300, da, proofFor(0, 3, 7300, da)), "n exceeds K");
        accept(0, 2, 7300);
        require(q.cursor() == 2, "first K");
        accept(2, 3, 7300);
        require(q.cursor() == 3, "remaining due");
    }
    function testEarlyPostAnchorAndCursorAhead() public {
        vm.roll(100); add();
        vm.roll(101); add();
        vm.roll(102);
        bytes memory da = hex"01";
        require(!attempt(0, 2, 100, da, proofFor(0, 2, 100, da)), "post anchor");
        accept(0, 1, 100); // early
        accept(1, 1, 100); // from ahead of due prefix
        require(q.cursor() == 1, "clamp");
    }
    function testSameBlockCutoffAndIndexOrder() public {
        vm.roll(100); add(); add();
        vm.roll(101); add();
        require(q.enqueueBlock(0) == 100 && q.enqueueBlock(1) == 100 && q.enqueueBlock(2) == 101,
            "enqueue blocks");
        vm.roll(102);
        accept(0, 2, 100); // both entries in the anchor block, in FIFO order
        require(q.cursor() == 2, "same block cutoff");
        bytes memory da = hex"01";
        require(!attempt(2, 3, 100, da, proofFor(2, 3, 100, da)), "next block admitted");
        accept(2, 3, 101);
    }
    function testEnvelopeCapAndContractCallerRejection() public {
        vm.roll(100); add(); vm.roll(101);
        require(!attempt(0, 1, 100, hex"", proofFor(0, 1, 100, hex"")), "empty envelope");
        require(!attempt(0, 1, 100, hex"0102030405", proofFor(0, 1, 100, hex"0102030405")),
            "oversize envelope");
        bytes memory data = hex"01020304";
        bytes memory proof = proofFor(0, 1, 100, data);
        AcceptanceForwarder forwarder = new AcceptanceForwarder();
        vm.prank(address(0x1234), address(0x1234));
        (bool ok,) = address(forwarder).call(abi.encodeCall(forwarder.forward, (v, 0, 1, 100, data, proof)));
        require(!ok && q.cursor() == 0, "contract caller accepted");
        vm.etch(address(0x5678), hex"ef01000000000000000000000000000000000000000001");
        vm.prank(address(0x5678), address(0x5678));
        (ok,) = address(v).call(abi.encodeCall(v.accept, (0, 1, 100, data, proof)));
        require(!ok && q.cursor() == 0, "delegated sender accepted");
        vm.prank(address(0x1234), address(0x1234));
        v.accept(0, 1, 100, data, proof);
        require(q.cursor() == 1, "direct EOA rejected");
    }
    function testLaterSettlementFailureRollsBackQueue() public {
        vm.roll(100); add(); vm.roll(101);
        bytes memory data = hex"abcd";
        bytes memory proof = proofFor(0, 1, 100, data);
        vm.prank(address(0x1234), address(0x1234));
        (bool ok, bytes memory reason) = address(v).call(abi.encodeCall(v.acceptThenFail, (0, 1, 100, data, proof)));
        require(!ok && keccak256(reason) == keccak256(abi.encodeWithSignature("Error(string)", "settlement failed")),
            "did not reach settlement failure");
        require(q.cursor() == 0 && v.lastAnchor() == 0 && q.outstandingWork() == 13, "partial settlement");
        require(q.credits(address(0x1234)) == 0 && q.feeBalance() == 13, "fee credit survived revert");
    }
    function testProofAndDaMismatchRollback() public {
        vm.roll(100); add(); vm.roll(101);
        bytes memory proof = proofFor(0, 1, 100, hex"abcd");
        require(!attempt(0, 1, 100, hex"abce", proof), "DA mismatch");
        require(!attempt(0, 1, 100, hex"abcd", hex"00"), "invalid proof");
        require(q.cursor() == 0 && v.lastAnchor() == 0 && q.outstandingWork() == 13, "rollback");
        require(q.feeBalance() == 13 && q.credits(address(0x1234)) == 0, "invalid proof paid fee");
        vm.prank(address(0x1234), address(0x1234));
        v.accept(0, 1, 100, hex"abcd", proof);
        require(q.cursor() == 1 && v.lastAnchor() == 100, "accept");
    }
    function testAcceptAtExpiryEquality() public {
        vm.roll(100); add(); vm.roll(7315);
        accept(0, 1, 7305);
        require(q.cursor() == 1 && !v.escaped(), "equality rejected");
    }
    function testAdmissionClosesAtRepresentableHorizon() public {
        vm.roll(100);
        uint256 age = type(uint256).max - 7200 - 102;
        ConfigurableAcceptance other = new ConfigurableAcceptance(age, 0);
        ForcedQueueV3 otherQueue = other.QUEUE();
        vm.roll(101);
        otherQueue.enqueue{value: 13}(hex"01");
        vm.roll(102);
        (bool ok,) = address(otherQueue).call{value: 13}(abi.encodeCall(otherQueue.enqueue, (hex"01")));
        require(!ok && otherQueue.tail() == 1, "unreachable expiry admitted");
    }
    function testRejectExpiryParameterOverflow() public {
        try new ConfigurableAcceptance(type(uint256).max, 1) {
            revert("age overflow accepted");
        } catch {}
        try new ConfigurableAcceptance(1, type(uint256).max) {
            revert("grace overflow accepted");
        } catch {}
        try new ConfigurableAcceptance(1, type(uint256).max - 7201) {
            revert("unreachable expiry accepted");
        } catch {}
    }
    function testOpaqueEntryIsCreditedOnProofBoundConsumption() public {
        // This byte string has no asserted authentication or guest outcome.
        // Authentication and forced Discard classification belong to the guest.
        vm.roll(100);
        q.enqueue{value: 16}(hex"ff010203");
        vm.roll(101); accept(0, 1, 100);
        require(q.credits(address(0x1234)) == 16 && q.cursor() == 1, "consumption fee");
    }
    function testFeesCreditedToSubmitterAndRefundedAfterEscape() public {
        vm.roll(100); add(); add();
        vm.roll(101); accept(0, 1, 100);
        require(q.credits(address(0x1234)) == 13 && q.credits(address(this)) == 0, "submitter credit");
        require(q.feeBalance() == 26, "liabilities retained");
        vm.roll(7316); v.triggerEscape();
        q.refund(1);
        require(q.credits(address(this)) == 13 && q.credits(address(0x1234)) == 13, "escape credits");
        (bool ok,) = address(q).call(abi.encodeCall(q.refund, (1)));
        require(!ok, "double refund");
        (ok,) = address(q).call(abi.encodeCall(q.refund, (0)));
        require(!ok, "consumed refund");
        vm.prank(address(0x1234), address(0x1234));
        q.withdrawFees();
        q.withdrawFees();
        require(q.feeBalance() == 0 && address(q).balance == 0, "liabilities not discharged");
    }
    function testEscapeStrictExpiryAndNoFurtherAccept() public {
        vm.roll(100); add();
        vm.roll(7315); // enqueue 100 + delay 7200 + N 10 + grace 5
        (bool ok,) = address(v).call(abi.encodeCall(v.triggerEscape, ()));
        require(!ok && !v.escaped(), "expiry equality");
        vm.roll(7316);
        bytes memory validProof = proofFor(0, 1, 7310, hex"01");
        require(!attempt(0, 1, 7310, hex"01", validProof), "overdue consumed before escape");
        require(q.cursor() == 0 && !v.escaped(), "overdue changed state");
        (ok,) = address(q).call{value: 13}(abi.encodeCall(q.enqueue, (hex"01")));
        require(!ok && q.tail() == 1, "overdue paid enqueue accepted");
        v.triggerEscape();
        require(v.escaped() && q.closed(), "not escaped and closed");
        (ok,) = address(q).call{value: 13}(abi.encodeCall(q.enqueue, (hex"01")));
        require(!ok && q.tail() == 1, "paid enqueue after escape");
        bytes memory da = hex"01";
        require(!attempt(0, 1, 7310, da, proofFor(0, 1, 7310, da)), "accepted after escape");
    }
}
