// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {AutopilotReserve} from "../src/AutopilotReserve.sol";
import {AutopilotExecution} from "../src/AutopilotExecution.sol";
import {AutopilotTestToken} from "../src/AutopilotTestToken.sol";

interface VmReserve {
    function prank(address) external;
    function expectRevert(bytes4) external;
}

contract TokenFixture {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        return _move(msg.sender, to, amount);
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        if (allowance[from][msg.sender] < amount) return false;
        allowance[from][msg.sender] -= amount;
        return _move(from, to, amount);
    }

    function _move(address from, address to, uint256 amount) private returns (bool) {
        if (balanceOf[from] < amount) return false;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract ExecutionFixture {
    address public immutable owner;
    bool public frozen;
    uint64 public usdc = 20_000_000_000;
    uint64 public btc = 6_000_000;

    constructor(address owner_) {
        owner = owner_;
    }

    function freeze() external {
        require(msg.sender == owner);
        frozen = true;
    }
}

contract ReserveExecutionVerifier {
    function verifyProof(bytes32, bytes calldata, bytes calldata proof) external pure {
        require(keccak256(proof) == keccak256(hex"1234"), "proof");
    }
}

contract AutopilotReserveTest {
    VmReserve constant vm = VmReserve(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant OWNER = address(0xA11CE);
    address constant MAKER = address(0xB0B);
    address constant OPERATOR = address(0xCAFE);
    uint256 constant MAKER_BTC = 20_000_000;

    TokenFixture usdc;
    TokenFixture btc;
    ExecutionFixture execution;
    AutopilotReserve reserve;

    function setUp() public {
        usdc = new TokenFixture();
        btc = new TokenFixture();
        execution = new ExecutionFixture(OWNER);
        reserve = new AutopilotReserve(address(execution), address(usdc), address(btc), MAKER, MAKER_BTC);
        usdc.mint(OWNER, reserve.OWNER_USDC_DEPOSIT());
        btc.mint(OWNER, reserve.OWNER_BTC_DEPOSIT());
        btc.mint(MAKER, MAKER_BTC);
        vm.prank(OWNER);
        usdc.approve(address(reserve), type(uint256).max);
        vm.prank(OWNER);
        btc.approve(address(reserve), type(uint256).max);
        vm.prank(MAKER);
        btc.approve(address(reserve), type(uint256).max);
    }

    function testExactFundingThenFreezeAndOrderedCashOut() public {
        vm.prank(OWNER);
        reserve.fundOwner();
        vm.prank(MAKER);
        reserve.fundMaker();
        require(usdc.balanceOf(address(reserve)) == 20_000_000_000, "owner usdc");
        require(btc.balanceOf(address(reserve)) == 26_000_000, "btc liquidity");
        vm.prank(OWNER);
        execution.freeze();
        vm.prank(OWNER);
        reserve.exitOwner();
        require(usdc.balanceOf(OWNER) == 20_000_000_000 && btc.balanceOf(OWNER) == 6_000_000, "owner return");
        require(btc.balanceOf(address(reserve)) == MAKER_BTC, "maker residual");
        vm.prank(MAKER);
        reserve.exitMaker();
        require(btc.balanceOf(MAKER) == MAKER_BTC && btc.balanceOf(address(reserve)) == 0, "maker return");
    }

    function testRejectsOperatorExitAndExitBeforeFreezeOrFunding() public {
        vm.prank(OWNER);
        reserve.fundOwner();
        vm.prank(OPERATOR);
        vm.expectRevert(AutopilotReserve.Unauthorized.selector);
        reserve.exitOwner();
        vm.prank(OWNER);
        vm.expectRevert(AutopilotReserve.NotFunded.selector);
        reserve.exitOwner();
        vm.prank(MAKER);
        reserve.fundMaker();
        vm.prank(OWNER);
        vm.expectRevert(AutopilotReserve.NotFrozen.selector);
        reserve.exitOwner();
    }

    function testRejectsDuplicateFundingAndDuplicateExits() public {
        vm.prank(OWNER);
        reserve.fundOwner();
        vm.prank(OWNER);
        vm.expectRevert(AutopilotReserve.AlreadyFunded.selector);
        reserve.fundOwner();
        vm.prank(MAKER);
        reserve.fundMaker();
        vm.prank(OWNER);
        execution.freeze();
        vm.prank(OWNER);
        reserve.exitOwner();
        vm.prank(OWNER);
        vm.expectRevert(AutopilotReserve.AlreadyExited.selector);
        reserve.exitOwner();
        vm.prank(MAKER);
        reserve.exitMaker();
        vm.prank(MAKER);
        vm.expectRevert(AutopilotReserve.AlreadyExited.selector);
        reserve.exitMaker();
    }

    function testBoundExecutionSettlesThenPaysActualPostTradeBalancesInEitherExitOrder() public {
        uint256 ownerUsdcBefore = usdc.balanceOf(OWNER);
        uint256 ownerBtcBefore = btc.balanceOf(OWNER);
        uint256 makerUsdcBefore = usdc.balanceOf(MAKER);
        uint256 makerBtcBefore = btc.balanceOf(MAKER);
        bytes32 vault = bytes32(uint256(1));
        bytes32 agent = bytes32(uint256(2));
        bytes32 rootA = bytes32(uint256(3));
        bytes32 rootB = bytes32(uint256(4));
        AutopilotExecution ledger = new AutopilotExecution(
            address(new ReserveExecutionVerifier()),
            bytes32(uint256(5)),
            vault,
            agent,
            OWNER,
            42,
            rootA,
            20_000_000_000,
            6_000_000,
            0,
            0
        );
        AutopilotReserve bound = new AutopilotReserve(address(ledger), address(usdc), address(btc), MAKER, MAKER_BTC);
        usdc.mint(OWNER, bound.OWNER_USDC_DEPOSIT());
        btc.mint(OWNER, bound.OWNER_BTC_DEPOSIT());
        btc.mint(MAKER, MAKER_BTC);
        vm.prank(OWNER);
        usdc.approve(address(bound), type(uint256).max);
        vm.prank(OWNER);
        btc.approve(address(bound), type(uint256).max);
        vm.prank(MAKER);
        btc.approve(address(bound), type(uint256).max);
        ledger.bindReserve(address(bound));
        bytes memory values = abi.encodePacked(
            bytes4(0x52564145),
            uint8(1),
            uint8(42),
            uint64(1),
            rootA,
            rootB,
            bytes32(uint256(6)),
            bytes32(uint256(7)),
            vault,
            agent,
            bytes20(OWNER),
            uint64(1_000),
            uint64(1),
            uint64(0),
            uint64(100_000_000),
            uint64(124_937),
            uint64(124_375),
            uint64(100_000_000)
        );
        vm.expectRevert(AutopilotExecution.InvalidExecution.selector);
        ledger.settle(values, hex"1234");
        vm.prank(OWNER);
        bound.fundOwner();
        vm.prank(MAKER);
        bound.fundMaker();
        ledger.settle(values, hex"1234");
        require(ledger.usdc() == 19_900_000_000 && ledger.btc() == 6_124_937, "actual trade");
        vm.prank(OWNER);
        ledger.freeze();
        vm.prank(MAKER);
        bound.exitMaker();
        require(
            usdc.balanceOf(MAKER) == makerUsdcBefore + 100_000_000
                && btc.balanceOf(MAKER) == makerBtcBefore + MAKER_BTC - 124_937,
            "maker actual remainder"
        );
        vm.prank(OWNER);
        bound.exitOwner();
        require(
            usdc.balanceOf(OWNER) == ownerUsdcBefore + 19_900_000_000
                && btc.balanceOf(OWNER) == ownerBtcBefore + 6_124_937,
            "owner actual balances"
        );
        vm.expectRevert(AutopilotExecution.FrozenExecution.selector);
        ledger.pinPreRoot(rootA);
    }

    function testMakerCanCancelUnmatchedFundingWithoutOwnerCooperation() public {
        vm.prank(MAKER);
        reserve.fundMaker();
        vm.prank(MAKER);
        reserve.cancelUnmatchedMaker();
        require(!reserve.makerFunded() && reserve.makerCancelled(), "cancelled maker");
        require(btc.balanceOf(MAKER) == MAKER_BTC, "maker restored");
        vm.prank(OWNER);
        reserve.fundOwner();
        vm.prank(OWNER);
        execution.freeze();
        vm.prank(OWNER);
        reserve.cancelUnmatchedOwner();
        require(!reserve.ownerFunded() && reserve.ownerCancelled(), "cancelled owner");
        require(usdc.balanceOf(OWNER) == reserve.OWNER_USDC_DEPOSIT(), "owner usdc restored");
        require(btc.balanceOf(OWNER) == reserve.OWNER_BTC_DEPOSIT(), "owner btc restored");
    }

    function testFixedSupplyTokensHaveExactAllocationsAndNoMintPath() public {
        AutopilotTestToken testUsdc = new AutopilotTestToken(OWNER, MAKER, 6);
        AutopilotTestToken testBtc = new AutopilotTestToken(OWNER, MAKER, 8);
        require(testUsdc.decimals() == 6 && testUsdc.totalSupply() == 20_000_000_000, "usdc supply");
        require(testUsdc.balanceOf(OWNER) == 20_000_000_000 && testUsdc.balanceOf(MAKER) == 0, "usdc distribution");
        require(testBtc.decimals() == 8 && testBtc.totalSupply() == 36_000_000, "btc supply");
        require(testBtc.balanceOf(OWNER) == 6_000_000 && testBtc.balanceOf(MAKER) == 30_000_000, "btc distribution");
        vm.prank(OWNER);
        testUsdc.approve(MAKER, 1);
        vm.prank(MAKER);
        testUsdc.transferFrom(OWNER, MAKER, 1);
        require(testUsdc.balanceOf(MAKER) == 1 && testUsdc.totalSupply() == 20_000_000_000, "transfer-only supply");
    }
}
