// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {DraftV2 as V} from "../src/DraftV2.sol";

interface Vm {
    function projectRoot() external view returns (string memory);
    function readFile(string calldata) external view returns (string memory);
    function parseBytes(string calldata) external pure returns (bytes memory);
    function trim(string calldata) external pure returns (string memory);
    function expectRevert(bytes4) external;
}

contract DraftV2Test {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function d(uint8 n) private pure returns (bytes32) {
        return bytes32(type(uint256).max / 255 * n);
    }

    function wide(uint8 n) private pure returns (uint128) {
        return (uint128(1) << 72) + n;
    }

    function boundary(uint8 n) private pure returns (V.Boundary memory) {
        return V.Boundary(
            uint64(0x10200) + n,
            d(n + 1),
            V.Prefix(n + 2, d(n + 3)),
            wide(n + 4),
            V.Prefix(n + 5, d(n + 6)),
            d(n + 12),
            wide(n + 7),
            [wide(n + 8), wide(n + 9), wide(n + 10), wide(n + 11)]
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

    function testStatementBytes() public view {
        V.Statement memory s;
        check(V.encode(s), "zero-statement");
        s.instance = d(1);
        s.asset = d(2);
        s.predecessor = d(3);
        s.height = 0x0102030405060708;
        s.epoch = 5;
        s.mode = 1;
        bytes memory publication = V.encodePublication(
            V.BatchPublicationV2(
                d(1), d(3), 5, 1, 0x20304, 1796227200, V.Prefix(39, d(28)), 71, V.Prefix(78, d(60)), d(48), d(61)
            )
        );
        check(publication, "publication");
        s.publicationRecord = sha256(publication);
        s.oldState = boundary(16);
        s.newState = boundary(32);
        s.orderedInputs = d(48);
        s.context = d(49);
        s.effects = d(50);
        s.outboxCount = 4;
        s.outboxRoot = d(51);
        s.outboxAmounts = [wide(52), wide(53), wide(54), wide(55)];
        s.exitEntitlements = d(56);
        check(V.encode(s), "statement");
    }

    function encodeLeaf(V.Leaf calldata l) external pure returns (bytes memory) {
        return V.encodeLeaf(l);
    }

    function testLeafBytesAndDisposition() public {
        V.Leaf memory l = V.Leaf(d(1), d(2), 5, 0x0102030405060708, 7, d(57), V.Kind.Provider, 0x1020304, d(58));
        check(V.encodeLeaf(l), "leaf");
        l.amount = 0;
        vm.expectRevert(V.InvalidLeaf.selector);
        this.encodeLeaf(l);
        l.amount = 1;
        l.kind = V.Kind.Burn;
        vm.expectRevert(V.InvalidLeaf.selector);
        this.encodeLeaf(l);
        l.beneficiary = bytes32(0);
        this.encodeLeaf(l);
        l.kind = V.Kind.Refund;
        vm.expectRevert(V.InvalidLeaf.selector);
        this.encodeLeaf(l);
    }
}
