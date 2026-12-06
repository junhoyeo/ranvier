// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.28;

import {ReplayPublication} from "../src/ReplayPublication.sol";
import {DAEnvelopeCommitment} from "../src/DAEnvelopeCommitment.sol";

interface Vm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
    function roll(uint256) external;
    function warp(uint256) external;
}

/// Test-only external wrappers; not a vault or verifier.
contract ReplayHarness is ReplayPublication {
    function digest(bytes calldata envelope) external pure returns (bytes32) {
        return DAEnvelopeCommitment.digest(envelope);
    }

    function publish(bytes calldata envelope, uint256 limit, bytes32 predecessor, uint64 epoch, uint8 mode)
        external
        returns (uint256)
    {
        return _publishReplay(envelope, limit, predecessor, epoch, mode);
    }

    function publication(uint256 id) external view returns (Publication memory) {
        return _replayPublication(id);
    }
}

contract ReplayPublicationTest {
    Vm constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function testExactBytesAndBlockContextAreRecorded() public {
        ReplayHarness harness = new ReplayHarness();
        bytes memory envelope = hex"000102ff00";
        VM.roll(100);
        VM.warp(200);
        VM.recordLogs();
        uint256 id = harness.publish(envelope, envelope.length, bytes32(uint256(42)), 3, 1);
        Vm.Log[] memory logs = VM.getRecordedLogs();
        ReplayPublication.Publication memory record = harness.publication(id);
        require(record.exists && record.commitment == harness.digest(envelope), "commitment");
        require(record.height == 100 && record.timestamp == 200, "context");
        require(record.envelopeLength == envelope.length && record.predecessor == bytes32(uint256(42)), "data");
        require(record.epoch == 3 && record.mode == 1, "mode");
        require(logs.length == 1 && logs[0].emitter == address(harness), "log");
        require(logs[0].topics[0] == keccak256("ReplayEnvelope(uint256,bytes)"), "event");
        require(logs[0].topics[1] == bytes32(id), "id");
        require(keccak256(abi.decode(logs[0].data, (bytes))) == keccak256(envelope), "bytes");
        uint256 next = harness.publish(hex"000102ff01", 5, bytes32(uint256(42)), 3, 1);
        require(next != id && harness.publication(next).commitment != record.commitment, "distinct");
        require(harness.publication(id).commitment == record.commitment, "changed original");
    }

    function testSameEnvelopeCanBePublishedAgainWithDistinctContext() public {
        ReplayHarness harness = new ReplayHarness();
        VM.roll(100);
        VM.warp(200);
        uint256 first = harness.publish(hex"ab", 1, bytes32(uint256(1)), 2, 0);
        VM.roll(101);
        VM.warp(201);
        uint256 second = harness.publish(hex"ab", 1, bytes32(uint256(2)), 3, 1);
        ReplayPublication.Publication memory a = harness.publication(first);
        ReplayPublication.Publication memory b = harness.publication(second);
        require(first != second && a.commitment == b.commitment, "publication identity");
        require(a.height == 100 && b.height == 101 && a.timestamp == 200 && b.timestamp == 201, "block context");
        require(a.predecessor != b.predecessor && a.epoch != b.epoch && a.mode != b.mode, "execution context");
    }

    function testIndependentKeccakVectors() public {
        ReplayHarness harness = new ReplayHarness();
        require(harness.digest(hex"") == 0x3aa9a1b8dc01e3ab5dd863f620ff806d1a33cc766f1f595e34cd051db976c29a, "empty");
        require(
            harness.digest(hex"616263") == 0x5d46414725cc7dd2d022f733fe903395cf1ffead8e9911e1aacf395e67c8e92b, "abc"
        );
        require(
            harness.digest(hex"000102ff00") == 0x5c974c4cf5e38696dcce67c27b1fe77b3a39dd48d2282a749750e3d371032ef5,
            "binary"
        );
        bytes memory longEnvelope = new bytes(256);
        for (uint256 i; i < longEnvelope.length; ++i) {
            longEnvelope[i] = bytes1(uint8(i));
        }
        require(
            harness.digest(longEnvelope) == 0x97354dcf84122945141f4e4c7f0d322cb032c1dbb0453dce6457f6af1114ce33,
            "u64 length"
        );
    }

    function testBoundsAndUnknownPublication() public {
        ReplayHarness harness = new ReplayHarness();
        (bool ok,) = address(harness).call(abi.encodeCall(harness.publish, (hex"", 5, bytes32(0), 0, 0)));
        require(!ok, "empty accepted");
        (ok,) = address(harness).call(abi.encodeCall(harness.publish, (hex"0001", 1, bytes32(0), 0, 0)));
        require(!ok, "oversized accepted");
        (ok,) = address(harness).staticcall(abi.encodeCall(harness.publication, (0)));
        require(!ok, "missing record accepted");
        require(harness.publish(hex"01", 1, bytes32(0), 0, 0) == 0, "failed call consumed id");
    }
}
