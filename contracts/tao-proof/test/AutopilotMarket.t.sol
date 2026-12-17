// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {AutopilotMarket} from "../src/AutopilotMarket.sol";

interface VmAutopilot {
    function warp(uint256) external;
    function prank(address) external;
    function expectRevert(bytes4) external;
}

/// Registry-shaped fixture. Production coverage is provided by
/// AutopilotReceipts; these tests isolate settlement state transitions without
/// constructing expensive Groth16 proofs.
contract ReceiptFixture {
    address public immutable publisher;
    bytes32 public immutable programKey;
    mapping(bytes32 => bytes32) public commitments;

    constructor(address publisher_, bytes32 key_) {
        publisher = publisher_;
        programKey = key_;
    }

    function record(bytes calldata values) external {
        require(msg.sender == publisher, "publisher");
        bytes32 digest;
        assembly ("memory-safe") { digest := calldataload(values.offset) }
        commitments[digest] = sha256(values);
    }
}

contract NotAReceiptRegistry {}

contract AutopilotMarketTest {
    VmAutopilot constant vm = VmAutopilot(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant OTHER = address(0xBEEF);
    bytes32 constant VAULT = keccak256("ranvier-anvil-vault");
    uint64 constant INITIAL_USDC = 20_000_000_000;
    uint64 constant INITIAL_BTC = 6_000_000;
    uint64 constant EXPIRES = 2_000;

    ReceiptFixture registry;
    AutopilotMarket market;

    function setUp() public {
        vm.warp(1_000);
        registry = new ReceiptFixture(address(this), bytes32(uint256(7)));
        market = new AutopilotMarket(address(registry), VAULT, INITIAL_USDC, INITIAL_BTC);
        market.openEpoch(1, 1_000, 100, 50, EXPIRES);
    }

    function receipt(bytes32 digest, uint64 preUsdc, uint64 preBtc, uint64 preUsed, uint64 preNonce, uint64 input, uint64 output)
        internal pure returns (bytes memory out)
    {
        out = abi.encodePacked(
            digest, preUsdc, preUsdc - input, preBtc, preBtc + output, preUsed, preUsed + input / 1_000_000,
            uint64(1_000), uint64(100), uint64(50), EXPIRES, uint64(1_000), preNonce, preNonce + 1, input, output
        );
    }

    function record(bytes memory values) internal {
        registry.record(values);
    }

    function testSettlesVerifiedReceiptAndConservesSyntheticBalances() public {
        uint64 poolUsdc = market.poolUsdc();
        uint64 poolBtc = market.poolBtc();
        bytes memory values = receipt(bytes32(uint256(1)), INITIAL_USDC, INITIAL_BTC, 0, 0, 100_000_000, 124_937);
        record(values);
        market.settle(values);
        require(market.usdc() == 19_900_000_000 && market.btc() == 6_124_937, "vault balances");
        require(market.used() == 100 && market.actionNonce() == 1, "counters");
        require(market.poolUsdc() + market.usdc() == poolUsdc + INITIAL_USDC, "usdc conservation");
        require(market.poolBtc() + market.btc() == poolBtc + INITIAL_BTC, "btc conservation");
        require(market.settled(bytes32(uint256(1))), "settled");
    }

    function testSecondReceiptUsesExactPredecessor() public {
        bytes memory first = receipt(bytes32(uint256(1)), INITIAL_USDC, INITIAL_BTC, 0, 0, 100_000_000, 124_937);
        record(first);
        market.settle(first);
        bytes memory second = receipt(bytes32(uint256(2)), 19_900_000_000, 6_124_937, 100, 1, 100_000_000, 124_937);
        record(second);
        market.settle(second);
        require(market.usdc() == 19_800_000_000 && market.used() == 200 && market.actionNonce() == 2, "second swap");
    }

    function testRejectsReplayMissingAndUnmatchedCommitments() public {
        bytes memory values = receipt(bytes32(uint256(1)), INITIAL_USDC, INITIAL_BTC, 0, 0, 100_000_000, 124_937);
        vm.expectRevert(AutopilotMarket.InvalidReceipt.selector);
        market.settle(values);
        record(values);
        bytes memory different = receipt(bytes32(uint256(1)), INITIAL_USDC, INITIAL_BTC, 0, 0, 100_000_000, 124_938);
        vm.expectRevert(AutopilotMarket.InvalidReceipt.selector);
        market.settle(different);
        market.settle(values);
        vm.expectRevert(AutopilotMarket.AlreadySettled.selector);
        market.settle(values);
    }

    function testRejectsStaleCountersAndInvalidPolicyAmounts() public {
        bytes memory stale = receipt(bytes32(uint256(3)), INITIAL_USDC, INITIAL_BTC, 0, 1, 100_000_000, 124_937);
        record(stale);
        vm.expectRevert(AutopilotMarket.InvalidReceipt.selector);
        market.settle(stale);
        bytes memory tooLarge = receipt(bytes32(uint256(4)), INITIAL_USDC, INITIAL_BTC, 0, 0, 101_000_000, 126_182);
        record(tooLarge);
        vm.expectRevert(AutopilotMarket.InvalidReceipt.selector);
        market.settle(tooLarge);
        bytes memory lowOutput = receipt(bytes32(uint256(5)), INITIAL_USDC, INITIAL_BTC, 0, 0, 100_000_000, 124_374);
        record(lowOutput);
        vm.expectRevert(AutopilotMarket.InvalidReceipt.selector);
        market.settle(lowOutput);
    }

    function testNewEpochPreservesBalancesAndLegitimatelyResetsCounters() public {
        bytes memory values = receipt(bytes32(uint256(1)), INITIAL_USDC, INITIAL_BTC, 0, 0, 100_000_000, 124_937);
        record(values);
        market.settle(values);
        vm.warp(1_001);
        market.openEpoch(2, 500, 50, 25, 3_000);
        require(market.usdc() == 19_900_000_000 && market.btc() == 6_124_937, "balances preserved");
        require(market.used() == 0 && market.actionNonce() == 0 && market.epoch() == 2, "grant reset");
        vm.expectRevert(AutopilotMarket.InvalidEpoch.selector);
        market.openEpoch(2, 500, 50, 25, 3_000);
    }

    function testRejectsWrongOperatorAndInvalidDeploymentOrEpoch() public {
        vm.prank(OTHER);
        vm.expectRevert(AutopilotMarket.Unauthorized.selector);
        market.openEpoch(2, 100, 100, 0, 3_000);
        vm.prank(OTHER);
        vm.expectRevert(AutopilotMarket.Unauthorized.selector);
        market.settle("");
        vm.expectRevert(AutopilotMarket.InvalidEpoch.selector);
        market.openEpoch(2, 99, 100, 0, 3_000);
        vm.expectRevert(AutopilotMarket.InvalidMarket.selector);
        new AutopilotMarket(address(0), VAULT, 0, 0);
        NotAReceiptRegistry malformed = new NotAReceiptRegistry();
        vm.expectRevert(AutopilotMarket.InvalidMarket.selector);
        new AutopilotMarket(address(malformed), VAULT, 0, 0);
    }
}
