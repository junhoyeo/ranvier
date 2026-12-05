// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;
import {NativeAccountPayoutFixture} from "./NativeAccountPayoutFixture.sol";

/// Only a reverting outer transaction can invoke the one-shot transport.
contract NativeAccountRollbackFixture {
    address private constant DRIVER = 0xf24FF3a9CF04c71Dbc94D0b566f7A27B94566cac;
    bytes32 private immutable GENESIS;
    error RolledBackAfterTransfer();

    constructor(bytes32 genesis) {
        require(block.chainid == 42 && block.number == 1 && msg.sender == DRIVER && blockhash(0) == genesis);
        GENESIS = genesis;
    }

    function runAndRevert() external payable {
        require(msg.sender == DRIVER);
        new NativeAccountPayoutFixture{value: msg.value}(GENESIS, 100000, false);
        revert RolledBackAfterTransfer();
    }
}
