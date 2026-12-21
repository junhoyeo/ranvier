// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {LocalTestMarket} from "../src/LocalTestMarket.sol";

interface VmLocalTestMarket {
    function chainId(uint256 newChainId) external;
    function prank(address) external;
    function expectRevert(bytes4 revertData) external;
}

contract LocalTestMarketTest {
    VmLocalTestMarket constant vm = VmLocalTestMarket(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant USER = address(0xBEEF);
    address constant MAKER = 0x0101010101010101010101010101010101010101;
    bytes32 constant INSTANCE = keccak256("ranvier-local-test-market");
    bytes32 constant ROOT_0 = keccak256("root-0");

    LocalTestMarket market;

    function setUp() public {
        vm.chainId(31_337);
        market = new LocalTestMarket(INSTANCE, ROOT_0, 0);
    }

    function testRecordsMakerSeedThenDepositAndSwap() public {
        bytes32 root1 = keccak256("root-1");
        market.record(1, 0, ROOT_0, root1, keccak256("seed"), MAKER, 7, true, 0, 0, 0, 0);

        bytes32 root2 = keccak256("root-2");
        market.record(2, 1, root1, root2, keccak256("deposit"), USER, 1, true, 0, 0, 1_000_000, 0);

        bytes32 root3 = keccak256("root-3");
        market.record(3, 2, root2, root3, keccak256("swap"), USER, 4, true, 1_000_000, 0, 750_000, 25_000);

        (uint64 usdc, uint64 btc) = market.balances(USER);
        require(usdc == 750_000 && btc == 25_000, "balance");
        require(market.headVersion() == 3 && market.headRoot() == root3, "head");
        require(market.transactions(3) == keccak256("swap"), "transaction");
    }

    function testBlockedAttemptPreservesBalanceAndMayKeepRoot() public {
        market.record(1, 0, ROOT_0, ROOT_0, keccak256("denied"), USER, 6, false, 0, 0, 0, 0);
        (uint64 usdc, uint64 btc) = market.balances(USER);
        require(usdc == 0 && btc == 0, "blocked balance");
        require(market.headVersion() == 1 && market.headRoot() == ROOT_0, "abort head");
    }

    function testRejectsUnauthorizedAndBadTransitions() public {
        vm.prank(USER);
        vm.expectRevert(LocalTestMarket.Unauthorized.selector);
        market.record(1, 0, ROOT_0, bytes32(uint256(1)), keccak256("untrusted"), USER, 1, true, 0, 0, 1, 0);

        vm.expectRevert(LocalTestMarket.InvalidEvent.selector);
        market.record(1, 0, ROOT_0, bytes32(uint256(1)), bytes32(0), USER, 1, true, 0, 0, 1, 0);

        vm.expectRevert(LocalTestMarket.InvalidTransition.selector);
        market.record(1, 0, ROOT_0, bytes32(uint256(1)), keccak256("accepted-denial"), USER, 6, true, 0, 0, 0, 0);

        vm.expectRevert(LocalTestMarket.InvalidMakerSeed.selector);
        market.record(1, 0, ROOT_0, bytes32(uint256(1)), keccak256("bad-seed"), USER, 7, true, 0, 0, 0, 0);
    }

    function testRejectsReplayStalePrestateAndWrongChain() public {
        bytes32 root1 = keccak256("root-1");
        bytes32 moveHash = keccak256("deposit");
        market.record(1, 0, ROOT_0, root1, moveHash, USER, 1, true, 0, 0, 1, 0);

        vm.expectRevert(LocalTestMarket.InvalidPreBalance.selector);
        market.record(2, 1, root1, bytes32(uint256(2)), keccak256("stale"), USER, 1, true, 0, 0, 2, 0);

        vm.expectRevert(LocalTestMarket.DuplicateMoveHash.selector);
        market.record(2, 1, root1, bytes32(uint256(2)), moveHash, USER, 1, true, 1, 0, 2, 0);

        vm.chainId(1);
        vm.expectRevert(LocalTestMarket.InvalidChain.selector);
        new LocalTestMarket(INSTANCE, ROOT_0, 0);
    }
}
