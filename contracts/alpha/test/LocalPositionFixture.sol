// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {AlphaStake} from "../src/AlphaStake.sol";

/// Test fixture, not settlement. No proofs, user-supplied beneficiaries, or public intake.
contract LocalPositionFixture {
    address private constant DRIVER = 0xf24FF3a9CF04c71Dbc94D0b566f7A27B94566cac;
    bytes32 private constant BENEFICIARY = bytes32(uint256(0xbeef));
    // Subnet 1's genesis hotkey on the private --chain dev fixture.
    bytes32 private constant HOTKEY = bytes32(0);

    struct Exit {
        uint64 amount;
        bool spent;
    }
    mapping(uint256 => Exit) public exits;
    uint256 public count;
    uint256 public book;
    error AfterExactMovement();

    constructor(bytes32 expectedGenesis) {
        require(block.chainid == 42 && block.number == 1 && msg.sender == DRIVER);
        require(expectedGenesis != 0 && blockhash(0) == expectedGenesis);
        (bool ok, bytes memory out) = address(0x805).call(abi.encodeWithSignature("setRejectLockedAlpha(bool)", true));
        require(ok && out.length == 0);
    }

    function pull(uint64 amount, bool rollback) external {
        require(msg.sender == DRIVER);
        AlphaStake.pullExact(HOTKEY, 1, amount, book);
        exits[count++] = Exit({amount: amount, spent: false});
        book += amount;
        if (rollback) revert AfterExactMovement();
    }

    // Partition only an unspent, actually pulled amount; no new backing or beneficiary.
    function split(uint256 index, uint64 part) external {
        Exit storage item = exits[index];
        require(msg.sender == DRIVER && index < count && !item.spent && part != 0 && part < item.amount);
        item.amount -= part;
        exits[count++] = Exit({amount: part, spent: false});
    }

    function pay(uint256 index, bool rollback) external {
        Exit storage item = exits[index];
        require(msg.sender == DRIVER && index < count && !item.spent);
        uint256 beforeBook = book;
        item.spent = true;
        book -= item.amount;
        AlphaStake.releaseExact(HOTKEY, 1, BENEFICIARY, item.amount, beforeBook);
        if (rollback) revert AfterExactMovement();
    }
}
