// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {AutopilotExecution} from "../src/AutopilotExecution.sol";

interface VmExecution {
    function prank(address) external;
    function expectRevert() external;
    function expectRevert(bytes4) external;
}

contract ExecutionVerifierFixture {
    bytes32 public immutable key;
    bytes32 public immutable acceptedProofHash;

    constructor(bytes32 key_, bytes32 acceptedProofHash_) {
        key = key_;
        acceptedProofHash = acceptedProofHash_;
    }

    function verifyProof(bytes32 key_, bytes calldata publicValues, bytes calldata proof) external view {
        publicValues;
        require(key_ == key && keccak256(proof) == acceptedProofHash, "invalid proof");
    }
}

contract AutopilotExecutionTest {
    VmExecution constant vm = VmExecution(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant OWNER = address(0xA11CE);
    address constant OTHER = address(0xBEEF);
    bytes32 constant KEY = bytes32(uint256(7));
    bytes32 constant VAULT = bytes32(uint256(8));
    bytes32 constant AGENT = bytes32(uint256(9));
    bytes32 constant ROOT_A = bytes32(uint256(10));
    bytes32 constant ROOT_B = bytes32(uint256(11));
    bytes constant PROOF = hex"1234";
    uint64 constant USDC = 20_000_000_000;
    uint64 constant BTC = 6_000_000;

    function receipt(
        bytes32 preRoot,
        bytes32 postRoot,
        bytes32 txHash,
        uint64 receiptEpoch,
        uint64 nonce,
        uint64 amountIn,
        uint64 amountOut,
        uint64 minOut,
        uint64 spentAfter
    ) internal pure returns (bytes memory) {
        return abi.encodePacked(
            bytes4(0x52564145),
            uint8(1),
            uint8(42),
            uint64(1),
            preRoot,
            postRoot,
            txHash,
            bytes32(uint256(22)),
            VAULT,
            AGENT,
            bytes20(OWNER),
            uint64(1_000),
            receiptEpoch,
            nonce,
            amountIn,
            amountOut,
            minOut,
            spentAfter
        );
    }

    function deploy(bytes memory values) internal returns (AutopilotExecution market) {
        values;
        ExecutionVerifierFixture verifier = new ExecutionVerifierFixture(KEY, keccak256(PROOF));
        market = new AutopilotExecution(address(verifier), KEY, VAULT, AGENT, OWNER, 42, ROOT_A, USDC, BTC, 0, 0);
    }

    function testVerifiesAndAtomicallySettlesSignedExecution() public {
        bytes memory values =
            receipt(ROOT_A, ROOT_B, bytes32(uint256(1)), 1, 0, 100_000_000, 124_937, 124_375, 100_000_000);
        AutopilotExecution market = deploy(values);
        market.settle(values, PROOF);
        require(market.usdc() == 19_900_000_000 && market.btc() == 6_124_937, "balances");
        require(market.spent() == 100_000_000 && market.actionNonce() == 1 && market.epoch() == 1, "counters");
        require(market.lastPostRoot() == ROOT_B && market.pendingPreRoot() == bytes32(0), "root transition");
        require(market.settled(sha256(values)) && market.settledTransactions(bytes32(uint256(1))), "replay guards");
    }

    function testRequiresFreshOperatorPinnedRootForNextLabSnapshot() public {
        bytes memory first =
            receipt(ROOT_A, ROOT_B, bytes32(uint256(1)), 1, 0, 100_000_000, 124_937, 124_375, 100_000_000);
        AutopilotExecution market = deploy(first);
        market.settle(first, PROOF);
        bytes32 rootC = bytes32(uint256(12));
        bytes memory second =
            receipt(rootC, bytes32(uint256(13)), bytes32(uint256(2)), 2, 0, 100_000_000, 124_937, 124_375, 100_000_000);
        vm.expectRevert(AutopilotExecution.InvalidExecution.selector);
        market.settle(second, PROOF);
        market.pinPreRoot(rootC);
        market.settle(second, PROOF);
        require(market.lastPostRoot() == bytes32(uint256(13)), "settled against pinned root");
    }

    function testRejectsWrongBindingAccountingReplayAndProof() public {
        bytes memory values =
            receipt(ROOT_A, ROOT_B, bytes32(uint256(1)), 1, 0, 100_000_000, 124_937, 124_375, 100_000_000);
        AutopilotExecution market = deploy(values);
        vm.expectRevert();
        market.settle(values, hex"00");
        bytes memory excessiveMin =
            receipt(ROOT_A, ROOT_B, bytes32(uint256(1)), 1, 0, 100_000_000, 124_937, 124_938, 100_000_000);
        vm.expectRevert();
        market.settle(excessiveMin, PROOF);
        market.settle(values, PROOF);
        vm.expectRevert(AutopilotExecution.AlreadySettled.selector);
        market.settle(values, PROOF);
    }

    function testOnlyOperatorCanPinOrSettleAndPinIsSingleUse() public {
        bytes memory values =
            receipt(ROOT_A, ROOT_B, bytes32(uint256(1)), 1, 0, 100_000_000, 124_937, 124_375, 100_000_000);
        AutopilotExecution market = deploy(values);
        vm.prank(OTHER);
        vm.expectRevert(AutopilotExecution.Unauthorized.selector);
        market.pinPreRoot(bytes32(uint256(12)));
        vm.prank(OTHER);
        vm.expectRevert(AutopilotExecution.Unauthorized.selector);
        market.settle(values, PROOF);
        vm.expectRevert(AutopilotExecution.PreRootAlreadyPinned.selector);
        market.pinPreRoot(bytes32(uint256(12)));
        market.settle(values, PROOF);
        market.pinPreRoot(bytes32(uint256(12)));
        require(market.pendingPreRoot() == bytes32(uint256(12)), "new root after consume");
    }

    function testRejectsEpochRegressionAndNonzeroNewEpochNonce() public {
        bytes memory first =
            receipt(ROOT_A, ROOT_B, bytes32(uint256(1)), 1, 0, 100_000_000, 124_937, 124_375, 100_000_000);
        AutopilotExecution market = deploy(first);
        market.settle(first, PROOF);
        bytes32 rootC = bytes32(uint256(12));
        market.pinPreRoot(rootC);
        bytes memory staleEpoch =
            receipt(rootC, bytes32(uint256(13)), bytes32(uint256(2)), 0, 0, 100_000_000, 124_937, 124_375, 100_000_000);
        vm.expectRevert(AutopilotExecution.InvalidExecution.selector);
        market.settle(staleEpoch, PROOF);
        bytes memory badNewEpoch =
            receipt(rootC, bytes32(uint256(13)), bytes32(uint256(3)), 2, 1, 100_000_000, 124_937, 124_375, 100_000_000);
        vm.expectRevert(AutopilotExecution.InvalidExecution.selector);
        market.settle(badNewEpoch, PROOF);
    }

    function testOwnerFreezeIrreversiblyClosesExecution() public {
        bytes memory values =
            receipt(ROOT_A, ROOT_B, bytes32(uint256(1)), 1, 0, 100_000_000, 124_937, 124_375, 100_000_000);
        AutopilotExecution market = deploy(values);
        vm.prank(OTHER);
        vm.expectRevert(AutopilotExecution.Unauthorized.selector);
        market.freeze();
        vm.prank(OWNER);
        market.freeze();
        require(market.frozen() && market.pendingPreRoot() == bytes32(0), "closed");
        vm.expectRevert(AutopilotExecution.FrozenExecution.selector);
        market.pinPreRoot(ROOT_A);
        vm.expectRevert(AutopilotExecution.FrozenExecution.selector);
        market.settle(values, PROOF);
        vm.prank(OWNER);
        vm.expectRevert(AutopilotExecution.FrozenExecution.selector);
        market.freeze();
    }

    function testCanDeployUnpinnedThenOperatorPinsBeforeFirstSettlement() public {
        ExecutionVerifierFixture verifier = new ExecutionVerifierFixture(KEY, keccak256(PROOF));
        AutopilotExecution market =
            new AutopilotExecution(address(verifier), KEY, VAULT, AGENT, OWNER, 42, bytes32(0), USDC, BTC, 0, 0);
        bytes memory values =
            receipt(ROOT_A, ROOT_B, bytes32(uint256(1)), 1, 0, 100_000_000, 124_937, 124_375, 100_000_000);
        vm.expectRevert(AutopilotExecution.InvalidExecution.selector);
        market.settle(values, PROOF);
        market.pinPreRoot(ROOT_A);
        market.settle(values, PROOF);
        require(market.lastPostRoot() == ROOT_B, "pinned after prefunding");
    }
}
