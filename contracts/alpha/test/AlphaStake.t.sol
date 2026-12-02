// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {AlphaStake, IAddressMapping, IStakingV2} from "../src/AlphaStake.sol";

interface Vm {
    function etch(address where, bytes calldata code) external;
    function expectRevert(bytes4 selector) external;
}

// Exposes the library only to this local contract test; never deploy as a vault.
contract Harness {
    function pull(bytes32 h, uint16 n, uint64 a) external {
        AlphaStake.pullExact(h, n, a);
    }

    function burn(bytes32 h, uint16 n, uint64 a) external {
        AlphaStake.burnExact(h, n, a);
    }
}

contract MappingFixture is IAddressMapping {
    function addressMapping(address a) external pure returns (bytes32) {
        return keccak256(abi.encode(a));
    }
}

contract StakingFixture is IStakingV2 {
    IAddressMapping constant MAP = IAddressMapping(address(0x080C));
    mapping(bytes32 hotkey => mapping(bytes32 coldkey => mapping(uint256 netuid => uint256))) public getStake;
    mapping(bytes32 hotkey => mapping(uint256 netuid => uint256)) public getTotalAlphaStaked;
    mapping(bytes32 coldkey => bool) public getRejectLockedAlpha;
    mapping(address owner => mapping(address spender => mapping(uint256 netuid => uint256))) public allowance;
    bool public roundCredit;
    bool public roundBurn;

    function seed(bytes32 h, bytes32 c, uint16 n, uint64 a) external {
        getStake[h][c][n] += a;
        getTotalAlphaStaked[h][n] += a;
    }

    function setReject(bytes32 c, bool value) external {
        getRejectLockedAlpha[c] = value;
    }

    function setRounding(bool credit, bool burn) external {
        roundCredit = credit;
        roundBurn = burn;
    }

    function approve(address spender, uint256 n, uint256 a) external {
        allowance[msg.sender][spender][n] = a;
    }

    function transferStakeFrom(address owner, address dst, bytes32 h, uint256 n, uint256 to, uint256 a) external {
        require(n == to);
        allowance[owner][msg.sender][n] -= a;
        getStake[h][MAP.addressMapping(owner)][n] -= a;
        getStake[h][MAP.addressMapping(dst)][n] += roundCredit ? a - 1 : a;
    }

    function burnAlpha(bytes32 h, uint256 a, uint256 n) external {
        getStake[h][MAP.addressMapping(msg.sender)][n] -= a;
        getTotalAlphaStaked[h][n] -= roundBurn ? a - 1 : a;
    }
}

contract AlphaStakeTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    StakingFixture constant staking = StakingFixture(address(0x0805));
    IAddressMapping constant map = IAddressMapping(address(0x080C));
    bytes32 constant HOTKEY = keccak256("fixture hotkey");
    uint16 constant SUBNET = 7;
    Harness vault;
    bytes32 owner;
    bytes32 custody;

    function setUp() public {
        vm.etch(address(map), type(MappingFixture).runtimeCode);
        vm.etch(address(staking), type(StakingFixture).runtimeCode);
        vault = new Harness();
        owner = map.addressMapping(address(this));
        custody = map.addressMapping(address(vault));
        staking.seed(HOTKEY, owner, SUBNET, 1_000_000);
        staking.setReject(custody, true);
        staking.approve(address(vault), SUBNET, 400_000);
    }

    function testPullAndBurnRawAlpha() public {
        vault.pull(HOTKEY, SUBNET, 400_000);
        require(staking.allowance(address(this), address(vault), SUBNET) == 0);
        require(staking.getStake(HOTKEY, owner, SUBNET) == 600_000);
        require(staking.getStake(HOTKEY, custody, SUBNET) == 400_000);
        vault.burn(HOTKEY, SUBNET, 30_000);
        require(staking.getStake(HOTKEY, custody, SUBNET) == 370_000);
        require(staking.getTotalAlphaStaked(HOTKEY, SUBNET) == 970_000);
    }

    function testRoundedCreditRevertsAllFixtureEffects() public {
        staking.setRounding(true, false);
        vm.expectRevert(AlphaStake.UnexpectedPositionChange.selector);
        vault.pull(HOTKEY, SUBNET, 400_000);
        require(staking.allowance(address(this), address(vault), SUBNET) == 400_000);
        require(staking.getStake(HOTKEY, owner, SUBNET) == 1_000_000);
        require(staking.getStake(HOTKEY, custody, SUBNET) == 0);
    }

    function testBurnChecksPoolAndCallerPosition() public {
        vault.pull(HOTKEY, SUBNET, 400_000);
        staking.setRounding(false, true);
        vm.expectRevert(AlphaStake.UnexpectedPositionChange.selector);
        vault.burn(HOTKEY, SUBNET, 30_000);
        require(staking.getStake(HOTKEY, custody, SUBNET) == 400_000);
        require(staking.getTotalAlphaStaked(HOTKEY, SUBNET) == 1_000_000);
    }

    function testRejectsUnsupportedPositionAndAmounts() public {
        vm.expectRevert(AlphaStake.InvalidPosition.selector);
        vault.pull(HOTKEY, 0, 400_000);
        vm.expectRevert(AlphaStake.InvalidAmount.selector);
        vault.pull(HOTKEY, SUBNET, type(uint64).max);
        vm.expectRevert(AlphaStake.InvalidAmount.selector);
        vault.burn(HOTKEY, SUBNET, 0);
        vm.expectRevert(AlphaStake.InsufficientPosition.selector);
        vault.burn(HOTKEY, SUBNET, 1);
        staking.setReject(custody, false);
        vm.expectRevert(AlphaStake.LockedStakeNotRejected.selector);
        vault.pull(HOTKEY, SUBNET, 400_000);
    }
}
