// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {V3Transition as V} from "../src/V3Transition.sol";
import {TaoProofStatement as S} from "../src/TaoProofStatement.sol";

interface VmV3 {
    function readFileBinary(string calldata path) external view returns (bytes memory);
}

contract V3TransitionTest {
    VmV3 constant VM = VmV3(address(uint160(uint256(keccak256("hevm cheat code")))));

    function repeat(uint8 b) private pure returns (uint256) {
        return (type(uint256).max / 255) * b;
    }

    function boundary(uint8 b) private pure returns (S.TaoBoundary memory) {
        return S.TaoBoundary(
            uint64(repeat(b)),
            bytes32(repeat(b + 1)),
            uint128(repeat(b + 2)),
            uint128(repeat(b + 3)),
            uint128(repeat(b + 4)),
            uint128(repeat(b + 5)),
            uint128(repeat(b + 6)),
            uint128(repeat(b + 7)),
            uint128(repeat(b + 8))
        );
    }

    function fixture() private pure returns (V.Transition memory t) {
        t.chainId = repeat(0x01);
        t.vault = address(uint160(repeat(0x02)));
        t.queue = address(uint160(repeat(0x03)));
        t.instance = bytes32(repeat(0x04));
        t.executionSpecDigest = bytes32(repeat(0x05));
        t.predecessor = bytes32(repeat(0x06));
        t.height = uint64(repeat(0x07));
        t.epoch = uint64(repeat(0x08));
        t.mode = 0x09;
        t.preRoot = bytes32(repeat(0x0a));
        t.preVersion = uint64(repeat(0x0b));
        t.postRoot = bytes32(repeat(0x0c));
        t.postVersion = uint64(repeat(0x0d));
        t.inputCount = uint64(repeat(0x0e));
        t.keptCount = uint64(repeat(0x0f));
        t.outputsSha3_256 = bytes32(repeat(0x10));
        t.daCommitment = bytes32(repeat(0x1a));
        t.forcedFrom = repeat(0x1b);
        t.forcedTo = repeat(0x1c);
        t.anchorBlock = repeat(0x1d);
        t.forcedAccTo = bytes32(repeat(0x1e));
        t.oldBoundary = boundary(0x11);
        t.newBoundary = boundary(0x21);
        t.outboxCount = uint64(repeat(0x2a));
        t.outboxRoot = bytes32(repeat(0x2b));
        t.alphaEffects = bytes32(repeat(0x2c));
        t.gasUsedTotal = uint128(repeat(0x2d));
        t.provingCostTotal = uint128(repeat(0x2e));
    }

    function testIndependentPythonVector() public view {
        V.Transition memory t = fixture();
        bytes memory data = V.encode(t);
        bytes memory expected = VM.readFileBinary("test/vectors/v3-transition.bin");
        require(data.length == 906 && keccak256(data) == keccak256(expected), "vector mismatch");
        require(V.digest(t) == 0x2e3b0cfe430c19e922e06173c8241ee8611add7c588c13758899eca9d3a1634c, "digest mismatch");
        t.provingCostTotal ^= 1;
        require(V.digest(t) != sha256(expected), "cost unbound");
    }
}
