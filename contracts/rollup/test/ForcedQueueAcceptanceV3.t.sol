// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.28;

import {ForcedQueueAcceptanceV3} from "../src/ForcedQueueAcceptanceV3.sol";
import {ForcedQueueV3} from "../src/ForcedQueueV3.sol";

interface AcceptanceVm {
    struct Log { bytes32[] topics; bytes data; address emitter; }
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
    function roll(uint256) external;
    function deal(address, uint256) external;
}

// Test-only verifier: binds exact derived values, but provides no proof security.
contract TestAcceptance is ForcedQueueAcceptanceV3 {
    constructor() ForcedQueueAcceptanceV3(QueueConfig(10, 2, 1, 1, 10000, 10000, 100, 10000, 10000, 1), 2, 10, 5, 4) {}
    function _verifyAcceptance(bytes memory values, bytes calldata proof) internal pure override returns (bool) {
        return proof.length == 32 && keccak256(values) == bytes32(proof);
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
        (ok,) = address(v).call(abi.encodeCall(v.accept, (from, to, anchor, da, proof)));
    }
    function accept(uint256 from, uint256 to, uint256 anchor) internal {
        bytes memory da = hex"abcd";
        v.accept(from, to, anchor, da, proofFor(from, to, anchor, da));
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
    function testEnvelopeCapAndForwardedPublication() public {
        vm.roll(100); add(); vm.roll(101);
        require(!attempt(0, 1, 100, hex"", hex""), "empty envelope");
        require(!attempt(0, 1, 100, hex"0102030405", hex""), "oversize envelope");
        bytes memory data = hex"01020304";
        bytes memory proof = proofFor(0, 1, 100, data);
        AcceptanceForwarder forwarder = new AcceptanceForwarder();
        vm.recordLogs();
        forwarder.forward(v, 0, 1, 100, data, proof);
        AcceptanceVm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 signature = keccak256("Accepted(uint256,uint256,uint256,bytes32,bytes32,bytes)");
        bool found;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(v) && logs[i].topics[0] == signature) {
                (uint256 anchor, bytes32 accumulator, bytes32 digest, bytes memory published) =
                    abi.decode(logs[i].data, (uint256, bytes32, bytes32, bytes));
                require(anchor == 100 && accumulator != bytes32(0) && digest != bytes32(0), "event fields");
                require(keccak256(published) == keccak256(data), "DA not published");
                found = true;
            }
        }
        require(found, "missing event");
    }
    function testProofAndDaMismatchRollback() public {
        vm.roll(100); add(); vm.roll(101);
        bytes memory proof = proofFor(0, 1, 100, hex"abcd");
        require(!attempt(0, 1, 100, hex"abce", proof), "DA mismatch");
        require(!attempt(0, 1, 100, hex"abcd", hex"00"), "invalid proof");
        require(q.cursor() == 0 && v.lastAnchor() == 0 && q.outstandingWork() == 13, "rollback");
        v.accept(0, 1, 100, hex"abcd", proof);
        require(q.cursor() == 1 && v.lastAnchor() == 100, "accept");
    }
    function testAcceptAtExpiryEquality() public {
        vm.roll(100); add(); vm.roll(7315);
        accept(0, 1, 7305);
        require(q.cursor() == 1 && !v.escaped(), "equality rejected");
    }
    function testRejectExpiryParameterOverflow() public {
        try new ConfigurableAcceptance(type(uint256).max, 1) {
            revert("age overflow accepted");
        } catch {}
        try new ConfigurableAcceptance(1, type(uint256).max) {
            revert("grace overflow accepted");
        } catch {}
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
        v.triggerEscape();
        require(v.escaped() && q.closed(), "not escaped and closed");
        (ok,) = address(q).call{value: 13}(abi.encodeCall(q.enqueue, (hex"01")));
        require(!ok && q.tail() == 1, "paid enqueue after escape");
        bytes memory da = hex"01";
        require(!attempt(0, 1, 7310, da, proofFor(0, 1, 7310, da)), "accepted after escape");
    }
}
