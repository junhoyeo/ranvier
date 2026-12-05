// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {TaoProofStatement as S} from "../src/TaoProofStatement.sol";

interface Vm {
    function projectRoot() external view returns (string memory);
    function readFile(string calldata) external view returns (string memory);
    function parseBytes(string calldata) external pure returns (bytes memory);
    function parseBytes32(string calldata) external pure returns (bytes32);
    function trim(string calldata) external pure returns (string memory);
    function expectRevert(bytes4) external;
}

/// Codec and inclusion parity against the frozen shared vectors. The same
/// fixtures are encoded independently in Rust (`tao_statement_wire.rs`) and by
/// the Python generator; all three must agree on every byte.
contract TaoProofStatementTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function testProofSystemV61SharedVector() public view {
        string memory path = string.concat(vm.projectRoot(), "/test/vectors/proof-system-v61.hex");
        bytes32 expected = vm.parseBytes32(vm.trim(vm.readFile(path)));
        require(sha256(abi.encodePacked("ranvier/proof-system/sp1-groth16/v6.1.0", bytes1(0))) == expected);
    }

    function d(uint8 n) private pure returns (bytes32) {
        bytes memory b = new bytes(32);
        for (uint8 i; i < 32; ++i) {
            b[i] = bytes1(n);
        }
        return bytes32(b);
    }

    function wide(uint8 n) private pure returns (uint128) {
        return (uint128(1) << 72) + n;
    }

    function boundary(uint8 n) private pure returns (S.TaoBoundary memory) {
        return S.TaoBoundary(
            0x10200 + n,
            d(n + 1),
            wide(n + 2),
            wide(n + 4),
            wide(n + 5),
            wide(n + 6),
            wide(n + 7),
            wide(n + 8),
            wide(n + 9)
        );
    }

    function check(bytes memory actual, string memory name) private view {
        string memory path = string.concat(vm.projectRoot(), "/test/vectors/", name, ".hex");
        bytes memory expected = vm.parseBytes(vm.trim(vm.readFile(path)));
        require(actual.length == expected.length, "length");
        for (uint256 i; i < actual.length; ++i) {
            require(actual[i] == expected[i], "byte mismatch");
        }
    }

    function join(bytes32[] memory parts) private pure returns (bytes memory out) {
        out = new bytes(parts.length * 32);
        for (uint256 i; i < parts.length; ++i) {
            for (uint256 j; j < 32; ++j) {
                out[i * 32 + j] = parts[i][j];
            }
        }
    }

    function check32(bytes32 actual, string memory name) private view {
        string memory path = string.concat(vm.projectRoot(), "/test/vectors/", name, ".hex");
        bytes32 expected = vm.parseBytes32(vm.trim(vm.readFile(path)));
        require(actual == expected, "digest mismatch");
    }

    function statement() private pure returns (S.Statement memory s) {
        s = S.Statement(
            d(1),
            d(2),
            S.sp1Groth16V6(),
            d(4),
            d(5),
            d(3),
            0x0102030405060708,
            5,
            1,
            7,
            6,
            d(48),
            d(49),
            bytes32(0),
            d(50),
            d(11),
            0x0F0E0D0C0B0A0908,
            d(12),
            0x0F0E0D0C0B0A0908 + 6,
            boundary(16),
            boundary(32),
            4,
            d(51)
        );
        s.taoEffects = S.taoEffects(s);
    }

    function leaf(uint256 i) private pure returns (S.Obligation memory) {
        return S.Obligation(
            d(1), 5, 0x0102030405060708, uint64(i), d(60 + uint8(i)), uint8(i % 2), 0x1000 + uint64(i), d(70 + uint8(i))
        );
    }

    function leaves(uint256 n) private pure returns (S.Obligation[] memory out) {
        out = new S.Obligation[](n);
        for (uint256 i; i < n; ++i) {
            out[i] = leaf(i);
        }
    }

    function zero() private pure returns (S.Statement memory s) {
        s.instance = 0;
        s.vkey = 0;
        s.proofSystem = 0;
        s.predecessor = 0;
        s.height = 0;
        s.epoch = 0;
        s.mode = 0;
        s.inputCount = 0;
        s.keptCount = 0;
        s.orderedInputs = 0;
        s.outputs = 0;
        s.taoEffects = 0;
        s.alphaEffects = 0;
        s.preStateRoot = 0;
        s.preVersion = 0;
        s.postStateRoot = 0;
        s.postVersion = 0;
        s.oldState = S.TaoBoundary(0, 0, 0, 0, 0, 0, 0, 0, 0);
        s.newState = S.TaoBoundary(0, 0, 0, 0, 0, 0, 0, 0, 0);
        s.outboxCount = 0;
        s.outboxRoot = 0;
    }

    function testStatementBytes() public view {
        bytes memory encoded = S.encode(statement());
        require(encoded.length == 808, "statement length");
        check(encoded, "statement");
        bytes memory zeroEncoded = S.encode(zero());
        require(zeroEncoded.length == 808, "zero statement length");
        check(zeroEncoded, "zero-statement");
    }

    function testTaoEffectsIsDerived() public pure {
        S.Statement memory s = statement();
        require(s.taoEffects == S.taoEffects(s), "derived");
        // A fresh fixture (memory struct assignment would alias the boundary).
        S.Statement memory other = statement();
        other.newState.supply += 1;
        require(other.taoEffects != S.taoEffects(other), "stale effects must not match");
        require(S.digest(s) != S.digest(other), "digest must change");
    }

    function testSp1Groth16Pin() public view {
        // SHA-256 of `ranvier/proof-system/sp1-groth16/v6.0.0` + NUL, the pinned
        // proof-system identity every settlement deployment must pin.
        check32(S.sp1Groth16V6(), "proof-system");
        require(S.EMPTY_OUTBOX_ROOT == bytes32(0), "empty root");
    }

    function encodeLeaf(S.Obligation calldata l) external pure returns (bytes memory) {
        return S.encodeLeaf(l);
    }

    function testLeafBytesAndRejection() public {
        S.Obligation memory l = S.Obligation(d(1), 5, 0x0102030405060708, 7, d(57), 0, 0x1020304, d(58));
        bytes memory encoded = S.encodeLeaf(l);
        require(encoded.length == 160, "leaf length");
        check(encoded, "leaf");
        l.amount = 0;
        vm.expectRevert(S.InvalidLeaf.selector);
        this.encodeLeaf(l);
        l.amount = 1;
        l.beneficiary = bytes32(0);
        vm.expectRevert(S.InvalidLeaf.selector);
        this.encodeLeaf(l);
        l.beneficiary = d(58);
        l.kind = 2;
        vm.expectRevert(S.InvalidLeaf.selector);
        this.encodeLeaf(l);
    }

    function testIntents() public view {
        check32(S.withdrawalIntent(d(1), d(81)), "intent-withdrawal");
        check32(S.depositRefundIntent(d(1), 0), "intent-deposit-refund");
        require(S.withdrawalIntent(d(1), d(81)) != S.depositRefundIntent(d(1), 0), "domains disjoint");
    }

    function testOutboxRoots() public view {
        check32(S.outboxRoot(new S.Obligation[](0)), "outbox-empty");
        check32(S.outboxRoot(leaves(1)), "outbox-one");
        check32(S.outboxRoot(leaves(2)), "outbox-two");
        check32(S.outboxRoot(leaves(3)), "outbox-three");
        check32(S.outboxRoot(leaves(5)), "outbox-five");
    }

    function testInclusionWitnesses() public view {
        S.Obligation[] memory three = leaves(3);
        S.Obligation[] memory five = leaves(5);
        bytes32 root3 = S.outboxRoot(three);
        bytes32 root5 = S.outboxRoot(five);
        check(S.encodeLeaf(three[2]), "outbox-three-leaf-2");
        check(join(S.siblingsOf(three, 2)), "outbox-three-witness-2");
        check(S.encodeLeaf(five[1]), "outbox-five-leaf-1");
        check(join(S.siblingsOf(five, 1)), "outbox-five-witness-1");
        check(S.encodeLeaf(five[4]), "outbox-five-leaf-4");
        check(join(S.siblingsOf(five, 4)), "outbox-five-witness-4");
        require(S.verifyInclusion(root3, 3, three[2], S.siblingsOf(three, 2)), "three index 2");
        require(S.verifyInclusion(root5, 5, five[1], S.siblingsOf(five, 1)), "five index 1");
        require(S.verifyInclusion(root5, 5, five[4], S.siblingsOf(five, 4)), "five index 4");
    }

    function testInclusionFailClosed() public {
        S.Obligation[] memory three = leaves(3);
        bytes32 root3 = S.outboxRoot(three);
        bytes32[] memory siblings = S.siblingsOf(three, 2);
        S.Obligation memory l = three[2];
        // Wrong root.
        require(!S.verifyInclusion(S.outboxRoot(leaves(5)), 3, l, siblings));
        // Wrong tree shape from a wrong count.
        require(!S.verifyInclusion(root3, 4, l, siblings));
        require(!S.verifyInclusion(root3, 0, l, siblings));
        // Tampered leaf.
        S.Obligation memory tampered = l;
        tampered.amount += 1;
        require(!S.verifyInclusion(root3, 3, tampered, siblings));
        // Out-of-range index.
        S.Obligation memory other = l;
        other.index = 3;
        require(!S.verifyInclusion(root3, 3, other, siblings));
        // Truncated and extended witnesses.
        bytes32[] memory short = new bytes32[](siblings.length - 1);
        for (uint256 i; i < short.length; ++i) {
            short[i] = siblings[i];
        }
        require(!S.verifyInclusion(root3, 3, l, short));
        bytes32[] memory extended = new bytes32[](siblings.length + 1);
        for (uint256 i; i < siblings.length; ++i) {
            extended[i] = siblings[i];
        }
        extended[siblings.length] = bytes32(uint256(9));
        require(!S.verifyInclusion(root3, 3, l, extended));
    }
}
