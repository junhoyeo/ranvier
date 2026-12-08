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

    function pattern(uint256 seed, uint256 length) private pure returns (uint256 value) {
        for (uint256 i; i < length; ++i) {
            value = (value << 8) | ((seed * 29 + i * 17) & 0xff);
        }
    }

    function patternedBoundary(uint256 seed) private pure returns (S.TaoBoundary memory) {
        return S.TaoBoundary(
            uint64(pattern(seed, 8)),
            bytes32(pattern(seed + 1, 32)),
            uint128(pattern(seed + 2, 16)),
            uint128(pattern(seed + 3, 16)),
            uint128(pattern(seed + 4, 16)),
            uint128(pattern(seed + 5, 16)),
            uint128(pattern(seed + 6, 16)),
            uint128(pattern(seed + 7, 16)),
            uint128(pattern(seed + 8, 16))
        );
    }

    function asymmetric() private pure returns (V.Transition memory t) {
        t.chainId = pattern(0, 32);
        t.vault = address(uint160(pattern(1, 20)));
        t.queue = address(uint160(pattern(2, 20)));
        t.instance = bytes32(pattern(3, 32));
        t.executionSpecDigest = bytes32(pattern(4, 32));
        t.predecessor = bytes32(pattern(5, 32));
        t.height = uint64(pattern(6, 8));
        t.epoch = uint64(pattern(7, 8));
        t.mode = uint8(pattern(8, 1));
        t.preRoot = bytes32(pattern(9, 32));
        t.preVersion = uint64(pattern(10, 8));
        t.postRoot = bytes32(pattern(11, 32));
        t.postVersion = uint64(pattern(12, 8));
        t.inputCount = uint64(pattern(13, 8));
        t.keptCount = uint64(pattern(14, 8));
        t.outputsSha3_256 = bytes32(pattern(15, 32));
        t.daCommitment = bytes32(pattern(16, 32));
        t.forcedFrom = pattern(17, 32);
        t.forcedTo = pattern(18, 32);
        t.anchorBlock = pattern(19, 32);
        t.forcedAccTo = bytes32(pattern(20, 32));
        t.oldBoundary = patternedBoundary(21);
        t.newBoundary = patternedBoundary(30);
        t.outboxCount = uint64(pattern(39, 8));
        t.outboxRoot = bytes32(pattern(40, 32));
        t.alphaEffects = bytes32(pattern(41, 32));
        t.gasUsedTotal = uint128(pattern(42, 16));
        t.provingCostTotal = uint128(pattern(43, 16));
    }

    function testAsymmetricPythonVector() public view {
        V.Transition memory t = asymmetric();
        bytes memory data = V.encode(t);
        bytes memory expected = VM.readFileBinary("test/vectors/v3-transition-asymmetric.bin");
        require(data.length == 906 && keccak256(data) == keccak256(expected), "asymmetric mismatch");
        require(V.digest(t) == 0xfcc1f3b685d17306af455a142a820f525965ad86b26b419f29263d7273c11f62, "asymmetric digest");
    }

    event log_named_uint(string key, uint256 val);

    function testLegacyBoundariesAndMeasureExtraction() public {
        S.TaoBoundary memory a = patternedBoundary(21);
        S.TaoBoundary memory b = patternedBoundary(30);
        uint256 start = gasleft();
        bytes memory actual = V.boundaries(a, b);
        emit log_named_uint("legacy boundary extraction gas", start - gasleft());
        S.Statement memory legacy;
        legacy.oldState = a;
        legacy.newState = b;
        bytes memory legacyBytes = S.encode(legacy);
        require(legacyBytes.length == 808 && actual.length == 304, "length");
        for (uint256 i; i < 304; ++i) {
            require(actual[i] == legacyBytes[464 + i], "boundary");
        }
        S.TaoBoundary memory zero;
        bytes memory zeros = V.boundaries(zero, zero);
        for (uint256 i; i < 304; ++i) {
            require(zeros[i] == 0, "zero boundary");
        }
    }

    function testFuzzLegacyBoundaryExtraction(S.TaoBoundary memory a, S.TaoBoundary memory b) public pure {
        S.Statement memory legacy;
        legacy.oldState = a;
        legacy.newState = b;
        legacy.outboxCount = type(uint64).max;
        legacy.outboxRoot = bytes32(type(uint256).max);
        bytes memory expected = S.encode(legacy);
        require(expected[768] == 0xff && expected[783] == 0xff, "missing nonzero suffix");
        bytes memory guard = new bytes(32);
        guard[0] = 0x7a;
        bytes memory actual = V.copyLegacyBoundaries(expected);
        require(keccak256(actual) == keccak256(V.boundaries(a, b)), "wrapper mismatch");
        require(actual.length == 304, "length");
        for (uint256 i; i < actual.length; ++i) {
            require(actual[i] == expected[464 + i], "boundary");
        }
        require(guard[0] == 0x7a, "overwrote previous allocation");
        uint256 lastWord;
        assembly ("memory-safe") { lastWord := mload(add(add(actual, 32), 288)) }
        require(uint128(lastWord) == 0, "nonzero padding");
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
