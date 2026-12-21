// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {AutopilotNativeMarket} from "../src/AutopilotNativeMarket.sol";
import {AutopilotNativeReceipts} from "../src/AutopilotNativeReceipts.sol";
import {SP1Verifier} from "../upstream/src/v6.1.0/SP1VerifierGroth16.sol";

interface VmNativeMarket {
    function chainId(uint256) external;
    function readFileBinary(string calldata) external view returns (bytes memory);
    function expectRevert(bytes4) external;
}

contract NativeBoardFixture {
    bytes32 public constant POLICY = bytes32(uint256(1));
    bytes32 public constant EXECUTION = bytes32(uint256(2));
    mapping(bytes32 => bytes32) public statements;

    function post(bytes calldata values, bytes32 id) external {
        statements[id] = sha256(values);
    }
}

contract AutopilotNativeMarketTest {
    VmNativeMarket constant vm = VmNativeMarket(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 constant VAULT = bytes32(uint256(8));
    bytes32 constant AGENT = bytes32(uint256(9));
    address constant OWNER = address(0xA11CE);
    bytes32 constant DIGEST = 0x3199e592a96c0fb5eac07bb89da96031419bf13ab3616f6297fabd8dab5e60e8;

    function setUp() public {
        vm.chainId(42);
    }

    function testRealPolicyProofBulletinThenMarketSettlement() public {
        bytes memory values = vm.readFileBinary("./test/vectors/autopilot/public-values.bin");
        bytes memory proof = vm.readFileBinary("./test/vectors/autopilot/solidity-proof.bin");
        AutopilotNativeReceipts board = new AutopilotNativeReceipts(address(new SP1Verifier()));
        board.record(board.POLICY(), values, proof);
        AutopilotNativeMarket market =
            new AutopilotNativeMarket(address(board), VAULT, OWNER, AGENT, marketKindPolicy());
        market.openEpoch(1, 1000, 100, 50, 1_797_588_406);
        market.settlePolicy(values);
        require(market.usdc() == 19_900_000_000 && market.btc() == 6_124_937 && market.used() == 100, "fill");
        require(market.settled(DIGEST), "bulletin id");
        require(market.usdc() + market.makerUsdc() == 20_000_000_000, "tUSDC supply");
        require(market.btc() + market.makerBtc() == 36_000_000, "tBTC supply");
        vm.expectRevert(AutopilotNativeMarket.AlreadySettled.selector);
        market.settlePolicy(values);
    }

    function testPolicyRejectsWrongEpochAndStalePredecessor() public {
        NativeBoardFixture board = new NativeBoardFixture();
        AutopilotNativeMarket market =
            new AutopilotNativeMarket(address(board), VAULT, OWNER, AGENT, marketKindPolicy());
        market.openEpoch(1, 1000, 100, 50, 2000);
        bytes memory values = policy(bytes32(uint256(1)), 20_000_000_000, 6_000_000, 0, 0, 100_000_000, 124_937, 1000);
        board.post(values, bytes32(uint256(1)));
        market.settlePolicy(values);
        bytes memory stale = policy(bytes32(uint256(2)), 20_000_000_000, 6_000_000, 0, 0, 100_000_000, 124_937, 1000);
        board.post(stale, bytes32(uint256(2)));
        vm.expectRevert(AutopilotNativeMarket.InvalidReceipt.selector);
        market.settlePolicy(stale);
        vm.expectRevert(AutopilotNativeMarket.InvalidMarket.selector);
        market.openEpoch(1, 1000, 100, 50, 2000);
    }

    function testExecutionUsesPinnedRootAndBulletinIdOnce() public {
        NativeBoardFixture board = new NativeBoardFixture();
        AutopilotNativeMarket market = new AutopilotNativeMarket(address(board), VAULT, OWNER, AGENT, 2);
        market.openEpoch(1, 1000, 100, 50, 2000);
        bytes32 rootA = bytes32(uint256(3));
        bytes memory values =
            execution(rootA, bytes32(uint256(4)), bytes32(uint256(5)), 0, 100_000_000, 124_937, 100_000_000);
        board.post(values, bytes32(uint256(5)));
        market.pinPreRoot(rootA);
        market.settleExecution(values);
        require(
            market.usdc() == 19_900_000_000 && market.btc() == 6_124_937 && market.used() == 100
                && market.actionNonce() == 1,
            "execution fill"
        );
        require(market.makerUsdc() == 100_000_000 && market.makerBtc() == 29_875_063, "maker fill");
        vm.expectRevert(AutopilotNativeMarket.AlreadySettled.selector);
        market.settleExecution(values);
    }

    function policy(
        bytes32 id,
        uint64 preUsdc,
        uint64 preBtc,
        uint64 preUsed,
        uint64 nonce,
        uint64 input,
        uint64 output,
        uint64 executedAt
    ) private pure returns (bytes memory) {
        return abi.encodePacked(
            id,
            preUsdc,
            preUsdc - input,
            preBtc,
            preBtc + output,
            preUsed,
            preUsed + input / 1_000_000,
            uint64(1000),
            uint64(100),
            uint64(50),
            uint64(2000),
            executedAt,
            nonce,
            nonce + 1,
            input,
            output
        );
    }

    function execution(
        bytes32 preRoot,
        bytes32 postRoot,
        bytes32 txId,
        uint64 nonce,
        uint64 input,
        uint64 output,
        uint64 spentAfter
    ) private pure returns (bytes memory) {
        return abi.encodePacked(
            bytes4(0x52564145),
            uint8(1),
            uint8(4),
            uint64(1),
            preRoot,
            postRoot,
            txId,
            bytes32(uint256(7)),
            VAULT,
            AGENT,
            bytes20(OWNER),
            uint64(1000),
            uint64(1),
            nonce,
            input,
            output,
            uint64(124_375),
            spentAfter
        );
    }

    function marketKindPolicy() private pure returns (uint8) {
        return 1;
    }
}
