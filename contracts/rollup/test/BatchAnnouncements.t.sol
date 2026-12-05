// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.28;

import {BatchAnnouncements, StatementV1} from "../src/BatchAnnouncements.sol";

interface Vm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
    function record() external;
    function accesses(address) external returns (bytes32[] memory, bytes32[] memory);
}

contract BatchAnnouncementsTest {
    Vm constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function repeated(uint8 b) private pure returns (bytes32) {
        return bytes32((type(uint256).max / 255) * b);
    }

    function transition() private pure returns (StatementV1.Transition memory) {
        return StatementV1.Transition(
            7,
            repeated(9),
            repeated(10),
            repeated(11),
            12,
            repeated(13),
            1,
            0x796b76332826d2ff4df455e3976497bcb531693e270f6c2bd509fc589d5ac453
        );
    }

    function testRustWireVector() public pure {
        bytes32 d = StatementV1.domain(
            repeated(1),
            964,
            address(bytes20(repeated(2))),
            address(bytes20(repeated(3))),
            address(bytes20(repeated(4))),
            42,
            99,
            repeated(5)
        );
        require(d == 0x065b3a87f583dcb20b817c48a6be3455f308774dfda79084b71785290976771b, "domain mismatch");
        bytes32 w = sha256(
            abi.encodePacked(
                "ranvier/withdrawals/v1",
                bytes1(0),
                d,
                uint64(7),
                uint64(1),
                repeated(6),
                repeated(7),
                repeated(8),
                uint64(1_100_000),
                uint64(100_000)
            )
        );
        StatementV1.Transition memory t = transition();
        require(w == t.withdrawalsHash, "withdrawal mismatch");
        require(
            sha256(StatementV1.publicValues(d, t, "ordered batch"))
                == 0x90db277d6b70c1a6c775025e4708fe6e7d0aae3812411d94abddf1523d89e88c,
            "statement mismatch"
        );
    }

    function testPublishesExactBytesAndDoesNotWriteAHead() public {
        BatchAnnouncements inbox = new BatchAnnouncements(repeated(1), address(3), address(4), 42, 99, repeated(5));
        StatementV1.Transition memory t = transition();
        bytes memory batchData = hex"000102ff";
        VM.record();
        VM.recordLogs();
        bytes32 id = inbox.announce(t, batchData);
        Vm.Log[] memory logs = VM.getRecordedLogs();
        (, bytes32[] memory writes) = VM.accesses(address(inbox));
        require(writes.length == 0, "announcement wrote state");
        require(logs.length == 1 && logs[0].emitter == address(inbox), "missing log");
        require(logs[0].topics[0] == keccak256("UnverifiedBatch(bytes32,address,bytes,bytes)"), "wrong log");
        require(
            logs[0].topics[1] == id && logs[0].topics[2] == bytes32(uint256(uint160(address(this)))), "wrong identity"
        );
        (bytes memory values, bytes memory data) = abi.decode(logs[0].data, (bytes, bytes));
        require(sha256(data) == sha256(batchData) && sha256(values) == id, "wrong payload");
        require(id == sha256(StatementV1.publicValues(inbox.domainHash(), t, data)), "wrong statement");
        require(id != inbox.announce(t, hex"010002ff"), "order unbound");
        t.postState = repeated(12);
        require(id != inbox.announce(t, batchData), "conflicting claims conflated");
    }
}
