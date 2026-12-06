// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.28;

import {ForcedQueueV3} from "../src/ForcedQueueV3.sol";
interface QueueVm {
    function deal(address, uint256) external;
    function prank(address) external;
    function roll(uint256) external;
}
contract ReentrantEnqueuer {
    ForcedQueueV3 public queue;
    uint256 public received;
    bool public reentrySucceeded;
    function enqueue(ForcedQueueV3 target) external payable {
        queue = target;
        target.enqueue{value: msg.value}(hex"01");
    }
    function claim() external { queue.withdrawFees(); }
    receive() external payable {
        received += msg.value;
        (bool ok,) = address(queue).call(abi.encodeCall(queue.withdrawFees, ()));
        reentrySucceeded = ok;
    }
}

contract RejectingEnqueuer {
    ForcedQueueV3 public queue;
    bool public accepts;
    function enqueue(ForcedQueueV3 target) external payable { queue = target; target.enqueue{value: msg.value}(hex"01"); }
    function withdraw() external { queue.withdrawFees(); }
    function allowPayment() external { accepts = true; }
    receive() external payable { require(accepts, "reject"); }
}

contract ForcedQueueV3Test {
    QueueVm constant vm = QueueVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    ForcedQueueV3 q;
    function admissionOpen() external pure returns (bool) { return true; }
    function setUp() public {
        vm.deal(address(this), 1 ether);
        // work = 10 + 2 + length; half-batch caps = 30 work, 6 bytes.
        q = new ForcedQueueV3(address(this), 10, 2, 1, 1, 60, 12, 2, 30, 6, 1);
    }
    function add(bytes memory data) internal { q.enqueue{value: 12 + data.length}(data); }
    function tryAdd(bytes memory data, uint256 fee) internal returns (bool ok) {
        (ok,) = address(q).call{value: fee}(abi.encodeCall(q.enqueue, (data)));
    }
    function hashAt(uint256 index) internal view returns (bytes32 h) { (h,,,) = q.checkpoints(index); }
    function testCapsAndRelease() public {
        add(hex"0102"); add(hex"0304");
        require(q.outstandingWork() == 28 && q.outstandingBytes() == 6, "accounting");
        vm.roll(block.number + 1);
        require(!tryAdd(hex"01", 13), "queue cap");
        q.consume(0, 1, hashAt(1), address(this));
        add(hex"0506");
        require(q.outstandingWork() == 28 && q.outstandingBytes() == 6, "refill");
        q = new ForcedQueueV3(address(this), 10, 2, 1, 1, 28, 100, 10, 100, 100, 1);
        add(hex"0102");
        require(!tryAdd(hex"01", 13), "work cap");
    }
    function testByteAndWorkCapsIndependently() public {
        q = new ForcedQueueV3(address(this), 10, 2, 1, 1, 200, 12, 10, 100, 100, 1);
        add(hex"0102"); add(hex"0304");
        require(!tryAdd(hex"01", 13), "byte cap");
        q = new ForcedQueueV3(address(this), 10, 2, 1, 1, 28, 200, 10, 100, 100, 1);
        add(hex"0102");
        require(!tryAdd(hex"01", 13), "work cap");
    }
    function testBlockCapsAndNoResetOnConsume() public {
        q = new ForcedQueueV3(address(this), 10, 2, 1, 1, 200, 200, 2, 100, 100, 1);
        add(hex"01"); add(hex"02");
        q.consume(0, 2, hashAt(2), address(this));
        require(!tryAdd(hex"03", 13), "count cap");
        vm.roll(block.number + 1); add(hex"03");
        q = new ForcedQueueV3(address(this), 10, 2, 1, 1, 100, 100, 10, 14, 100, 1);
        add(hex"0102");
        require(!tryAdd(hex"01", 13), "block work cap");
        q = new ForcedQueueV3(address(this), 10, 2, 1, 1, 100, 100, 10, 100, 3, 1);
        add(hex"0102");
        require(!tryAdd(hex"01", 13), "block byte cap");
    }
    function testRejectsUnusableConfigurations() public {
        try new ForcedQueueV3(address(this), 10, 2, 1, 1, 25, 100, 10, 100, 100, 1) {
            revert("accepted insufficient batch work");
        } catch {}
        try new ForcedQueueV3(address(this), 10, 2, 1, 1, 100, 3, 10, 100, 100, 1) {
            revert("accepted insufficient batch bytes");
        } catch {}
        try new ForcedQueueV3(address(this), 10, 2, 1, 1, 100, 100, 10, 12, 100, 1) {
            revert("accepted insufficient block work");
        } catch {}
        try new ForcedQueueV3(address(this), 10, 2, 1, 1, 100, 100, 10, 100, 1, 1) {
            revert("accepted insufficient block bytes");
        } catch {}
        try new ForcedQueueV3(address(this), 10, 2, 1, 1, 100, 100, 10, 100, 100, type(uint256).max) {
            revert("accepted unrepresentable fee");
        } catch {}
    }
    function testFeesAndOpaqueBytes() public {
        require(!tryAdd(hex"", 12), "empty");
        require(!tryAdd(hex"ff", 12) && !tryAdd(hex"ff", 14), "fee");
        add(hex"ff"); // Guest decides whether this opaque entry is valid.
        require(q.feeBalance() == 13 && q.tail() == 1, "fee accounting");
    }
    receive() external payable {}
    function testFeesCreditedOnlyAfterConsumption() public {
        add(hex"01");
        (bool ok,) = address(q).call(abi.encodeCall(q.withdrawFees, ()));
        require(!ok && q.feeBalance() == 13, "unearned fee");
        q.consume(0, 1, hashAt(1), address(this));
        require(q.credits(address(this)) == 13, "credit");
        uint256 beforeBalance = address(this).balance;
        q.withdrawFees();
        require(address(this).balance == beforeBalance + 13 && q.feeBalance() == 0, "fee payout");
    }
    function testRefundAuthorizationAndReentrantWithdrawal() public {
        ReentrantEnqueuer recipient = new ReentrantEnqueuer();
        recipient.enqueue{value: 13}(q);
        q.close();
        q.refund(0); // anyone can credit the original enqueuer
        require(q.credits(address(recipient)) == 13 && q.credits(address(this)) == 0, "refund redirected");
        recipient.claim();
        require(recipient.received() == 13 && !recipient.reentrySucceeded(), "reentrant withdrawal");
        require(q.feeBalance() == 0 && q.credits(address(recipient)) == 0, "liability remains");
    }
    function testRejectedFeeTransferRestoresCreditAndCanRetry() public {
        RejectingEnqueuer recipient = new RejectingEnqueuer();
        recipient.enqueue{value: 13}(q);
        q.close(); q.refund(0);
        (bool ok,) = address(recipient).call(abi.encodeCall(recipient.withdraw, ()));
        require(!ok && q.credits(address(recipient)) == 13 && q.feeBalance() == 13, "credit lost");
        recipient.allowPayment(); recipient.withdraw();
        require(q.credits(address(recipient)) == 0 && q.feeBalance() == 0, "retry failed");
    }
    function testDeadlineAndIndependentPrefix() public {
        vm.roll(100);
        bytes memory one = hex"abcd";
        bytes32 seed = keccak256(abi.encode("ranvier/forced-queue/v3", block.chainid, address(q)));
        add(one);
        bytes32 expected = keccak256(abi.encode(seed, uint256(0), address(this), keccak256(one), uint256(7300)));
        require(hashAt(1) == expected, "first prefix");
        vm.roll(105);
        bytes memory two = hex"1234"; add(two);
        expected = keccak256(abi.encode(expected, uint256(1), address(this), keccak256(two), uint256(7305)));
        require(hashAt(2) == expected, "second prefix");
        (,,,uint256 first) = q.checkpoints(1);
        (,,,uint256 second) = q.checkpoints(2);
        require(first == 7300 && second == 7305, "deadlines");
        vm.roll(7301);
        require(q.cursor() == 0, "deadline is not enforcement");
    }
    function testCursorAuthorizationAndReplay() public {
        add(hex"01"); add(hex"02");
        bytes32 first = hashAt(1); bytes32 second = hashAt(2);
        vm.prank(address(0x1234));
        (bool ok,) = address(q).call(abi.encodeCall(q.consume, (0, 1, first, address(this))));
        require(!ok, "unauthorized");
        (ok,) = address(q).call(abi.encodeCall(q.consume, (0, 2, first, address(this))));
        require(!ok, "wrong prefix");
        (ok,) = address(q).call(abi.encodeCall(q.consume, (1, 2, second, address(this))));
        require(!ok, "skipped");
        (ok,) = address(q).call(abi.encodeCall(q.consume, (0, 3, second, address(this))));
        require(!ok, "past tail");
        q.consume(0, 1, first, address(this));
        (ok,) = address(q).call(abi.encodeCall(q.consume, (0, 1, first, address(this))));
        require(!ok, "replay");
        q.consume(1, 2, second, address(this));
        require(q.outstandingWork() == 0 && q.outstandingBytes() == 0, "outstanding");
    }
}
