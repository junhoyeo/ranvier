// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.28;

import {ForcedQueueV3} from "../src/ForcedQueueV3.sol";

interface QueueVm {
    function deal(address, uint256) external;
    function prank(address) external;
}

contract ForcedQueueV3Test {
    QueueVm constant vm = QueueVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    ForcedQueueV3 q;

    function setUp() public {
        vm.deal(address(this), 1 ether);
        q = new ForcedQueueV3(address(this), 20, 2, 1, 60, 40, 2, 30, 20, 1);
    }

    function testAdmissionFailsClosedForOpaqueAndMalformedBytes() public {
        bytes[4] memory inputs = [bytes(hex""), bytes(hex"00"), bytes(hex"ff"), bytes(hex"010203040506")];
        for (uint256 i; i < inputs.length; ++i) {
            (bool ok,) = address(q).call{value: 3}(abi.encodeCall(q.enqueue, (inputs[i])));
            require(!ok, "admission must be disabled");
        }
        require(q.tail() == 0 && q.cursor() == 0 && q.feeBalance() == 0, "state changed");
        require(q.outstandingWork() == 0 && q.outstandingBytes() == 0, "reservation changed");
        require(address(q).balance == 0, "fee retained");
    }

    function testCursorCannotAdvanceOrBeReplayed() public {
        vm.prank(address(0x1234));
        (bool ok,) = address(q).call(abi.encodeCall(q.consume, (0, 1, bytes32(0))));
        require(!ok, "unauthorized");
        (ok,) = address(q).call(abi.encodeCall(q.consume, (0, 1, bytes32(0))));
        require(!ok, "beyond tail");
        (ok,) = address(q).call(abi.encodeCall(q.consume, (0, 0, bytes32(0))));
        require(!ok && q.cursor() == 0, "empty range");
    }

    function testFixedDeadlineAndHalfBatchCaps() public view {
        require(q.DEADLINE_BLOCKS() == 7200, "deadline");
        require(q.WORK_CAP() == 30 && q.BYTE_CAP() == 20, "caps");
    }
}
