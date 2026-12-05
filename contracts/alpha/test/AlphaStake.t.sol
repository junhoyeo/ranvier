// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {AlphaStake} from "../src/AlphaStake.sol";

interface Vm {
    function expectRevert(bytes4 selector) external;
}

// Internal library entry points called only by the test, never a deployable vault API.
contract Harness {
    function pull(bytes32 h, uint16 n, uint64 a) external {
        AlphaStake.pullExact(h, n, a, 0);
    }

    function release(bytes32 b, uint64 a, uint256 book) external {
        AlphaStake.releaseExact(bytes32(0), 1, b, a, book);
    }

    function burn(bytes32 h, uint16 n, uint64 a) external {
        AlphaStake.burnExact(h, n, a, a);
    }
}

contract AlphaStakeTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    Harness vault = new Harness();

    function testRejectsRootSubnet() public {
        vm.expectRevert(AlphaStake.InvalidPosition.selector);
        vault.pull(bytes32(0), 0, 1);
        vm.expectRevert(AlphaStake.InvalidPosition.selector);
        vault.burn(bytes32(0), 0, 1);
    }

    function testReleaseRejectsEmptyBeneficiaryAndUnbookedAmount() public {
        vm.expectRevert(AlphaStake.InvalidPosition.selector);
        vault.release(bytes32(0), 1, 1);
        vm.expectRevert(AlphaStake.InsufficientPosition.selector);
        vault.release(bytes32(uint256(1)), 3, 2);
    }

    function testRejectsZeroOrUnrepresentableAmount() public {
        vm.expectRevert(AlphaStake.InvalidAmount.selector);
        vault.pull(bytes32(0), 1, 0);
        vm.expectRevert(AlphaStake.InvalidAmount.selector);
        vault.burn(bytes32(0), 1, uint64(type(int64).max) + 1);
        vm.expectRevert(AlphaStake.InvalidAmount.selector);
        vault.pull(bytes32(0), 1, type(uint64).max);
    }
}
