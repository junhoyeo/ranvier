// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {TaoInclusion} from "./TaoInclusion.sol";
import {InboxMapping498, InboxBalance498} from "./OrderedTaoInbox.sol";

interface ClaimSettlement {
    function instance() external view returns (bytes32);
    function depositRecords() external view returns (address);
    function acceptedHead() external view returns (bytes32);
    function acceptedHeight() external view returns (uint64);
    function acceptedEpoch() external view returns (uint64);
    function outboxOf(uint64 height) external view returns (uint64, bytes32);
    function acceptedBoundary()
        external
        view
        returns (uint64, bytes32, uint128, uint128, uint128, uint128, uint128, uint128, uint128);
}

interface ClaimInbox {
    function instance() external view returns (bytes32);
    function VAULT() external view returns (address);
    function count() external view returns (uint64);
    function prefix(uint64 count_) external view returns (bytes32, uint128);
}

interface ClaimNativeTransfer {
    function transferKeepAlive(bytes32 beneficiary, uint256 amount) external;
}

/// Abstract only: no deployable funded implementation or proof authority exists here.
/// A future qualified concrete contract must itself be the receiving inbox vault.
abstract contract AbstractTaoClaims {
    ClaimSettlement internal immutable SETTLEMENT;
    ClaimInbox internal immutable INBOX;
    bytes32 internal immutable INSTANCE;
    bytes32 internal immutable SETTLEMENT_CODEHASH;
    bytes32 internal immutable INBOX_CODEHASH;
    mapping(uint64 => mapping(uint64 => bool)) public spentPosition;
    mapping(bytes32 => bool) public spentIntent;
    uint128 public paidWithdrawals;
    uint128 public paidRefunds;
    error InvalidClaim();
    error NoAcceptedHead();
    error NativeMismatch();
    error InsufficientBacking();

    constructor(
        address settlement,
        bytes32 settlementCodehash,
        address inbox,
        bytes32 inboxCodehash,
        bytes32 instance_
    ) {
        if (
            settlement == address(0) || inbox == address(0) || instance_ == bytes32(0)
                || settlementCodehash == bytes32(0) || inboxCodehash == bytes32(0)
        ) revert InvalidClaim();
        SETTLEMENT = ClaimSettlement(settlement);
        INBOX = ClaimInbox(inbox);
        INSTANCE = instance_;
        SETTLEMENT_CODEHASH = settlementCodehash;
        INBOX_CODEHASH = inboxCodehash;
    }

    function _requireCoverage(uint256 principal, uint256 paid, uint256 actual) internal pure {
        if (paid > principal || actual < principal - paid) revert InsufficientBacking();
    }

    function _checkBacking(uint256 actual) private view {
        (, uint128 principal) = INBOX.prefix(INBOX.count());
        _requireCoverage(principal, uint256(paidWithdrawals) + uint256(paidRefunds), actual);
    }

    function _recordDelivery(uint8 kind, uint64 amount) private {
        (,,,, uint128 issuedWithdrawals, uint128 issuedRefunds,,,) = SETTLEMENT.acceptedBoundary();
        if (kind == 0) {
            paidWithdrawals += amount;
            if (paidWithdrawals > issuedWithdrawals) revert InvalidClaim();
        } else {
            paidRefunds += amount;
            if (paidRefunds > issuedRefunds) revert InvalidClaim();
        }
    }

    function _claim(bytes memory leaf, bytes32[] memory siblings) internal {
        if (address(SETTLEMENT).code.length == 0 || address(SETTLEMENT).codehash != SETTLEMENT_CODEHASH) {
            revert InvalidClaim();
        }
        if (SETTLEMENT.acceptedHead() == bytes32(0)) revert NoAcceptedHead();
        if (
            address(INBOX).code.length == 0 || address(INBOX).codehash != INBOX_CODEHASH
                || SETTLEMENT.instance() != INSTANCE || INBOX.instance() != INSTANCE
                || SETTLEMENT.depositRecords() != address(INBOX) || INBOX.VAULT() != address(this)
        ) revert InvalidClaim();
        if (leaf.length != 160) revert InvalidClaim();
        bytes32 leafInstance;
        uint64 epoch;
        uint64 height;
        uint64 index;
        bytes32 intent;
        uint64 amount;
        bytes32 beneficiary;
        assembly {
            leafInstance := mload(add(leaf, 63))
            epoch := shr(192, mload(add(leaf, 95)))
            height := shr(192, mload(add(leaf, 103)))
            index := shr(192, mload(add(leaf, 111)))
            intent := mload(add(leaf, 119))
            amount := shr(192, mload(add(leaf, 152)))
            beneficiary := mload(add(leaf, 160))
        }
        if (
            leafInstance != INSTANCE || height == 0 || height > SETTLEMENT.acceptedHeight()
                || epoch > SETTLEMENT.acceptedEpoch()
        ) revert InvalidClaim();
        (uint64 count, bytes32 root) = SETTLEMENT.outboxOf(height);
        if (
            !TaoInclusion.verify(leaf, count, index, siblings, root) || spentPosition[height][index]
                || spentIntent[intent]
        ) revert InvalidClaim();
        bytes32 source = InboxMapping498(address(0x80c)).addressMapping(address(this));
        if (source == bytes32(0) || source == beneficiary) revert InvalidClaim();
        uint256 beforeSource = InboxBalance498(address(0x80e)).getFreeBalance(source);
        uint256 beforeRecipient = InboxBalance498(address(0x80e)).getFreeBalance(beneficiary);
        _checkBacking(beforeSource);
        _recordDelivery(uint8(leaf[119]), amount);
        spentPosition[height][index] = true;
        spentIntent[intent] = true;
        ClaimNativeTransfer(address(0x800)).transferKeepAlive(beneficiary, amount);
        uint256 afterSource = InboxBalance498(address(0x80e)).getFreeBalance(source);
        if (
            afterSource + amount != beforeSource
                || InboxBalance498(address(0x80e)).getFreeBalance(beneficiary) != beforeRecipient + amount
        ) revert NativeMismatch();
        _checkBacking(afterSource);
    }
}
