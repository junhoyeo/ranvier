// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;
import {InboxMapping498, InboxBalance498} from "./OrderedTaoInbox.sol";

interface Transfer498 {
    function transferKeepAlive(bytes32, uint256) external;
}

/// One-shot private 498 transport experiment. Runtime has no callable release method.
contract NativeAccountPayoutFixture {
    address private constant DRIVER = 0xf24FF3a9CF04c71Dbc94D0b566f7A27B94566cac;
    bytes32 public constant RECIPIENT = bytes32(uint256(0x7777));
    bytes32 public immutable SOURCE;
    error Rollback();

    constructor(bytes32 genesis, uint64 amount, bool rollback) payable {
        require(block.chainid == 42 && block.number >= 1 && tx.origin == DRIVER);
        require(genesis != 0 && blockhash(0) == genesis);
        require(msg.value > 0 && msg.value % 1e9 == 0 && amount > 0);
        SOURCE = InboxMapping498(address(0x80c)).addressMapping(address(this));
        uint256 beforeSource = InboxBalance498(address(0x80e)).getFreeBalance(SOURCE);
        uint256 beforeRecipient = InboxBalance498(address(0x80e)).getFreeBalance(RECIPIENT);
        require(beforeSource >= msg.value / 1e9);
        Transfer498(address(0x800)).transferKeepAlive(RECIPIENT, amount);
        require(InboxBalance498(address(0x80e)).getFreeBalance(SOURCE) + amount == beforeSource);
        require(InboxBalance498(address(0x80e)).getFreeBalance(RECIPIENT) == beforeRecipient + amount);
        if (rollback) revert Rollback();
    }
}
