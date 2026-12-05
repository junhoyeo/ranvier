// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.28;

import {ForcedQueueV3} from "../src/ForcedQueueV3.sol";

interface QueueVm {
    function roll(uint256) external;
    function deal(address, uint256) external;
    function prank(address) external;
}

contract ForcedQueueV3Test {
    QueueVm constant vm = QueueVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    ForcedQueueV3 q;

    function setUp() public {
        vm.deal(address(this), 1 ether);
        // Half-batch caps: 30 work, 20 bytes. Every entry reserves 2 work and 1 byte overhead.
        q = new ForcedQueueV3(address(this), 20, 2, 1, 60, 40, 2, 30, 20, 1);
    }

    function add(bytes memory data, uint256 work) internal {
        q.enqueue{value: work + 2}(data, work);
    }

    function tryAdd(bytes memory data, uint256 work, uint256 value) internal returns (bool ok) {
        (ok,) = address(q).call{value: value}(abi.encodeCall(q.enqueue, (data, work)));
    }

    function hashAt(uint256 index) internal view returns (bytes32 hash) {
        (hash,,,) = q.checkpoints(index);
    }

    function testCapsAndRelease() public {
        add(hex"010203040506070809", 13); // 15 work, 10 bytes
        add(hex"010203040506070809", 13);
        require(q.outstandingWork() == 30 && q.outstandingBytes() == 20, "cap boundary");
        vm.roll(block.number + 1);
        require(!tryAdd(hex"01", 1, 3), "queue exceeds cap");
        q.consume(0, 1, hashAt(1));
        require(q.outstandingWork() == 15 && q.outstandingBytes() == 10, "release");
        add(hex"010203040506070809", 13);
        require(q.outstandingWork() == 30 && q.outstandingBytes() == 20, "refill");
    }

    function testIndependentWorkAndByteCaps() public {
        add(hex"01", 20);
        vm.roll(block.number + 1);
        require(!tryAdd(hex"01", 7, 9), "work limit");
        q = new ForcedQueueV3(address(this), 20, 2, 1, 100, 20, 10, 100, 100, 1);
        add(hex"010203040506070809", 1);
        vm.roll(block.number + 1);
        require(!tryAdd(hex"01", 1, 3), "byte limit");
    }

    function testPerBlockCapsDoNotResetWhenConsumed() public {
        add(hex"01", 1);
        add(hex"02", 1);
        q.consume(0, 2, hashAt(2));
        require(!tryAdd(hex"03", 1, 3), "entry cap reset");
        vm.roll(block.number + 1);
        add(hex"03", 1);
        q = new ForcedQueueV3(address(this), 20, 2, 1, 100, 100, 10, 6, 5, 1);
        add(hex"0102", 4);
        require(!tryAdd(hex"01", 1, 3), "work block cap");
        vm.roll(block.number + 1);
        add(hex"01020304", 1);
        require(!tryAdd(hex"01", 1, 3), "byte block cap");
    }

    function testDeadlinesAreImmutableAndOpaqueEntriesAccepted() public {
        vm.roll(100);
        add(hex"ff", 1); // Opaque bytes: validity belongs to the guest.
        (,,, uint256 first) = q.checkpoints(1);
        require(first == 7300, "first deadline");
        vm.roll(200);
        add(hex"ff", 1);
        (,,, uint256 unchanged) = q.checkpoints(1);
        (,,, uint256 second) = q.checkpoints(2);
        require(unchanged == first && second == 7400, "deadline reset");
        vm.roll(7301);
        require(q.cursor() == 0, "deadline does not consume");
    }

    function testPrefixMatchesIndependentAbiFold() public {
        vm.roll(100);
        bytes memory first = hex"abcd";
        bytes memory second = hex"123456";
        bytes32 seed = keccak256(abi.encode("ranvier/forced-queue/v3", block.chainid, address(q)));
        add(first, 3);
        bytes32 expected = keccak256(abi.encode(seed, uint256(0), address(this), keccak256(first), uint256(3), uint256(7300)));
        require(hashAt(1) == expected, "first fold");
        vm.roll(105);
        add(second, 4);
        expected = keccak256(abi.encode(expected, uint256(1), address(this), keccak256(second), uint256(4), uint256(7305)));
        require(hashAt(2) == expected, "second fold");
    }

    function testAuthorizationPrefixAndReplay() public {
        add(hex"01", 1);
        add(hex"02", 1);
        bytes32 first = hashAt(1);
        bytes32 second = hashAt(2);
        vm.prank(address(0x1234));
        (bool ok,) = address(q).call(abi.encodeCall(q.consume, (0, 1, first)));
        require(!ok, "unauthorized");
        (ok,) = address(q).call(abi.encodeCall(q.consume, (0, 2, first)));
        require(!ok, "wrong prefix");
        (ok,) = address(q).call(abi.encodeCall(q.consume, (1, 2, second)));
        require(!ok, "skipped prefix");
        (ok,) = address(q).call(abi.encodeCall(q.consume, (0, 3, second)));
        require(!ok, "past tail");
        q.consume(0, 1, first);
        (ok,) = address(q).call(abi.encodeCall(q.consume, (0, 1, first)));
        require(!ok, "replay");
        (ok,) = address(q).call(abi.encodeCall(q.consume, (1, 1, first)));
        require(!ok, "empty");
        q.consume(1, 2, second);
        require(q.outstandingWork() == 0 && q.outstandingBytes() == 0, "not cleared");
    }

    function testInvalidLimitsAndFee() public {
        require(!tryAdd(hex"", 1, 3), "empty");
        require(!tryAdd(hex"01", 0, 2), "zero work");
        require(!tryAdd(hex"01", 21, 23), "per tx limit");
        require(!tryAdd(hex"01", 1, 2), "underpay");
        require(!tryAdd(hex"01", 1, 4), "overpay");
        require(q.tail() == 0 && q.feeBalance() == 0, "failed admission changed state");
    }
}
