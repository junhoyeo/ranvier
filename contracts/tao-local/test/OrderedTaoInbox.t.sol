// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {OrderedTaoInbox} from "./OrderedTaoInbox.sol";

interface Vm {
    function chainId(uint256) external;
    function roll(uint256) external;
    function setBlockhash(uint256, bytes32) external;
    function prank(address) external;
    function deal(address, uint256) external;
    function mockCall(address, bytes calldata, bytes calldata) external;
}

contract OrderedTaoInboxTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant DRIVER = 0xf24FF3a9CF04c71Dbc94D0b566f7A27B94566cac;
    bytes32 constant INSTANCE = bytes32(uint256(7));
    bytes32 constant RECEIVER = bytes32(uint256(8));
    bytes32 constant REFUND = bytes32(uint256(9));
    OrderedTaoInbox inbox;

    function setUp() public {
        vm.chainId(42);
        vm.roll(1);
        vm.setBlockhash(0, bytes32(uint256(1)));
        vm.mockCall(address(0x80c), abi.encodeWithSignature("addressMapping(address)"), abi.encode(REFUND));
        nativeBalance(0);
        vm.prank(DRIVER);
        inbox = new OrderedTaoInbox(bytes32(uint256(1)), INSTANCE);
        vm.deal(DRIVER, 1 ether);
    }

    function nativeBalance(uint256 value) internal {
        vm.mockCall(address(0x80e), abi.encodeWithSignature("getFreeBalance(bytes32)"), abi.encode(value));
    }

    function testOrderedPrefixesAndNativeDelta() public {
        (bytes32 zero, uint128 initial) = inbox.prefix(0);
        require(zero == 0 && initial == 0);
        nativeBalance(3);
        vm.prank(DRIVER);
        inbox.deposit{value: 3e9}(RECEIVER);
        bytes32 first = sha256(
            abi.encodePacked(
                "ranvier/tao-deposit/v1",
                bytes1(0),
                inbox.instance(),
                bytes32(0),
                uint64(0),
                RECEIVER,
                REFUND,
                uint64(3)
            )
        );
        (bytes32 got, uint128 total) = inbox.prefix(1);
        require(got == first && total == 3);
        nativeBalance(8);
        vm.prank(DRIVER);
        inbox.deposit{value: 5e9}(RECEIVER);
        bytes32 second = sha256(
            abi.encodePacked(
                "ranvier/tao-deposit/v1", bytes1(0), inbox.instance(), first, uint64(1), RECEIVER, REFUND, uint64(5)
            )
        );
        (got, total) = inbox.prefix(2);
        require(got == second && total == 8 && inbox.count() == 2);
        (got, total) = inbox.prefix(1);
        require(got == first && total == 3);
    }

    function testRejectInexactAndWrongNativeDelta() public {
        vm.prank(DRIVER);
        (bool ok,) = address(inbox).call{value: 1}(abi.encodeCall(inbox.deposit, (RECEIVER)));
        require(!ok);
        nativeBalance(4);
        vm.prank(DRIVER);
        (ok,) = address(inbox).call{value: 3e9}(abi.encodeCall(inbox.deposit, (RECEIVER)));
        require(!ok && inbox.count() == 0);
        nativeBalance(3);
        vm.prank(DRIVER);
        (ok,) = address(inbox).call{value: 3e9}(abi.encodeCall(inbox.deposit, (bytes32(0))));
        require(!ok && inbox.count() == 0);
    }
}
