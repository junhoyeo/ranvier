// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {InboxMapping498, InboxBalance498} from "./OrderedTaoInbox.sol";
import {Transfer498} from "./NativeAccountPayoutFixture.sol";

/// Isolated spec-498 experiment. No claim or successful release entry exists.
contract NativeRollbackObservation {
    address private constant DRIVER = 0xf24FF3a9CF04c71Dbc94D0b566f7A27B94566cac;
    bytes32 public constant RECIPIENT = bytes32(uint256(0x7777));
    uint256 private constant AMOUNT = 100_000;
    bytes32 public immutable SOURCE;
    // Synthetic claim bookkeeping for this rollback observation, not a real claim.
    bytes32 public constant INTENT = keccak256("local-native-rollback-observation");
    mapping(uint64 => mapping(uint64 => bool)) public spentPosition;
    mapping(bytes32 => bool) public spentIntent;
    uint128 public paid;
    error AfterTransfer(uint256 source, uint256 recipient);
    error UnexpectedInnerResult(bytes data);
    event Restored(
        bytes32 indexed source,
        bytes32 indexed recipient,
        uint256 sourceBefore,
        uint256 recipientBefore,
        uint256 sourceInFrame,
        uint256 recipientInFrame
    );

    constructor(bytes32 genesis) payable {
        require(block.chainid == 42 && block.number == 1 && msg.sender == DRIVER);
        require(genesis != bytes32(0) && blockhash(0) == genesis && msg.value == 300_000 * 1e9);
        SOURCE = InboxMapping498(address(0x80c)).addressMapping(address(this));
        require(SOURCE != RECIPIENT && SOURCE != bytes32(0));
        require(balance(SOURCE) == 300_000 && balance(RECIPIENT) == 0);
    }

    function balance(bytes32 account) private view returns (uint256) {
        return InboxBalance498(address(0x80e)).getFreeBalance(account);
    }

    /// No caller can reach the success path of this function: it always reverts.
    function transferThenRevert() external {
        require(msg.sender == address(this));
        require(!spentPosition[1][0] && !spentIntent[INTENT] && paid == 0);
        spentPosition[1][0] = true;
        spentIntent[INTENT] = true;
        paid = uint128(AMOUNT);
        Transfer498(address(0x800)).transferKeepAlive(RECIPIENT, AMOUNT);
        require(spentPosition[1][0] && spentIntent[INTENT] && paid == AMOUNT);
        revert AfterTransfer(balance(SOURCE), balance(RECIPIENT));
    }

    /// Persist only an observation of a rolled-back subcall. The transfer is never committed.
    function observe() external {
        require(msg.sender == DRIVER);
        uint256 src = balance(SOURCE);
        uint256 dst = balance(RECIPIENT);
        (bool ok, bytes memory data) = address(this).call(abi.encodeCall(this.transferThenRevert, ()));
        bytes memory expected = abi.encodeWithSelector(AfterTransfer.selector, src - AMOUNT, dst + AMOUNT);
        if (ok || keccak256(data) != keccak256(expected)) revert UnexpectedInnerResult(data);
        require(balance(SOURCE) == src && balance(RECIPIENT) == dst);
        require(!spentPosition[1][0] && !spentIntent[INTENT] && paid == 0);
        emit Restored(SOURCE, RECIPIENT, src, dst, src - AMOUNT, dst + AMOUNT);
    }
}
