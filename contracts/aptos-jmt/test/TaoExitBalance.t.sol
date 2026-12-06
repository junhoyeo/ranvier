// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.30;
import {TaoExitBalance as B} from "../src/TaoExitBalance.sol";

contract BalanceHarness {
    function resolve(bytes32 root, bytes32 owner, B.Witness memory w) external view returns (uint64) {
        return B.resolve(root, owner, w);
    }
    function legacy(bytes memory v) external pure returns (uint64) { return B.legacyBalance(v); }
    function primary(bytes memory v) external pure returns (uint64) { return B.primaryBalance(B.group(v)); }
    function parse(bytes memory v) external pure returns (B.Members memory) { return B.group(v); }
    function metadata(bytes memory v) external pure { B.checkMetadata(B.group(v)); }
    function keys(bytes32 owner, bytes32 handle) external pure returns (bytes memory, bytes memory, bytes memory, bytes memory) {
        return (B.coinStoreKey(owner), B.conversionKey(), B.objectGroupKey(owner), B.mappingKey(handle));
    }
}
contract TaoExitBalanceTest {
    BalanceHarness h = new BalanceHarness();
    bytes32 constant ONE = bytes32(uint256(1));
    function member(string memory name, bytes memory value) internal pure returns (bytes memory) {
        bytes memory n = bytes(name);
        return abi.encodePacked(ONE, hex"0e", "fungible_asset", bytes1(uint8(n.length)), n, hex"00", bytes1(uint8(value.length)), value);
    }
    function store(uint64 balance) internal pure returns (bytes memory b) {
        b = abi.encodePacked(bytes32(uint256(10)), bytes8(0), hex"00");
        for (uint256 i; i < 8; ++i) b[32+i] = bytes1(uint8(balance >> (8*i)));
    }
    function concurrent(uint64 value, uint64 max) internal pure returns (bytes memory b) {
        b = new bytes(16);
        for (uint256 i; i < 8; ++i) { b[i] = bytes1(uint8(value >> (8*i))); b[8+i] = bytes1(uint8(max >> (8*i))); }
    }
    function testLegacyLayout() public view {
        bytes memory raw = new bytes(105); raw[0] = 0x2a;
        require(h.legacy(raw) == 42);
        raw[8] = 0x02;
        (bool ok,) = address(h).staticcall(abi.encodeCall(h.legacy, (raw)));
        require(!ok);
    }
    function testInlineBalance() public view {
        bytes memory group = abi.encodePacked(hex"01", member("FungibleStore", store(42)));
        require(h.primary(group) == 42);
    }
    function testSerializedTagOrdering() public view {
        bytes memory objectCore = abi.encodePacked(ONE, hex"066f626a6563740a4f626a656374436f72650000");
        bytes memory fungibleStore = member("FungibleStore", store(5));
        B.Members memory m = h.parse(abi.encodePacked(hex"02", objectCore, fungibleStore));
        require(m.hasObjectCore && m.hasStore);
        (bool ok,) = address(h).staticcall(abi.encodeCall(h.parse, (abi.encodePacked(hex"02", fungibleStore, objectCore))));
        require(!ok);
    }
    function testRejectDuplicateAndUnsortedAndTrailing() public view {
        bytes memory a = member("FungibleStore", store(1));
        bytes memory b = member("ConcurrentFungibleBalance", concurrent(1, 2));
        (bool ok,) = address(h).staticcall(abi.encodeCall(h.parse, (abi.encodePacked(hex"02", a, a)))); require(!ok);
        bytes memory reason;
        (ok, reason) = address(h).staticcall(abi.encodeCall(h.parse, (abi.encodePacked(hex"02", b, a))));
        require(!ok && bytes4(reason) == B.InvalidEncoding.selector);
        (ok,) = address(h).staticcall(abi.encodeCall(h.parse, (abi.encodePacked(hex"01", a, hex"00")))); require(!ok);
        (ok,) = address(h).staticcall(abi.encodeCall(h.parse, (hex"8000"))); require(!ok);
    }
    function testMetadataValidation() public view {
        bytes memory objectCore = abi.encodePacked(ONE, hex"066f626a6563740a4f626a656374436f72650059", new bytes(89));
        bytes memory paired = abi.encodePacked(ONE, hex"04636f696e0e506169726564436f696e547970650031", ONE, hex"0874616f5f636f696e0754616f436f696e");
        bytes memory metadataValue = hex"0354616f0354414f090000";
        bytes memory m = abi.encodePacked(hex"03", paired, objectCore, member("Metadata", metadataValue));
        h.metadata(m);
        metadataValue[8] = 0x08;
        m = abi.encodePacked(hex"03", paired, objectCore, member("Metadata", metadataValue));
        (bool ok,) = address(h).staticcall(abi.encodeCall(h.metadata, (m)));
        require(!ok);
    }
    function testEmptyMemberIsNotAbsence() public view {
        B.Members memory m = h.parse(abi.encodePacked(hex"01", member("FungibleStore", "")));
        require(m.hasStore && m.store.length == 0);
        m = h.parse(abi.encodePacked(hex"01", member("DispatchFunctionStore", "")));
        require(m.hasDispatch);
    }
}
