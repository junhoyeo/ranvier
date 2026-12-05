// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

/// Internal accounting only. This abstract component is not a vault and cannot
/// authenticate a head, deposit, proof, outbox leaf, or native balance. An
/// integrating vault must establish those facts atomically before calling it.
abstract contract EscapeAccounting {
    uint256 public constant FREEZE_DELAY_BLOCKS = 21_600;
    uint256 public lastAcceptedBlock = block.number;
    bool public frozen;
    bytes32 public frozenRoot;
    uint64 public frozenVersion;
    uint64 public frozenConsumedCount;
    uint64 public frozenDepositCount;
    uint128 public remainingSupply;
    uint128 public remainingUnconsumed;
    uint128 public remainingWithdrawals;
    uint128 public remainingIssuedRefunds;
    mapping(bytes32 => bool) public escapedAccount;
    mapping(uint64 => bool) public refundedDeposit;
    mapping(uint64 => mapping(uint64 => bool)) public paidOutboxPosition;
    mapping(bytes32 => bool) public paidOutboxIntent;

    error Frozen();
    error NotFrozen();
    error TooEarly();
    error Invalid();

    /// Called only after a proof has been accepted and its head stored.
    function _acceptedHead() internal {
        if (frozen) revert Frozen();
        lastAcceptedBlock = block.number;
    }

    /// Values must come from this vault's authenticated storage, in the same
    /// transaction; caller-provided snapshots are not an authority boundary.
    /// Outstanding obligations must exclude all deliveries before freezing.
    function _freeze(
        bytes32 root, uint64 version, uint64 consumedCount, uint64 depositCount,
        uint128 unconsumed, uint128 supply, uint128 withdrawals, uint128 issuedRefunds
    ) internal {
        if (frozen) revert Frozen();
        if (block.number < lastAcceptedBlock + FREEZE_DELAY_BLOCKS) revert TooEarly();
        if (consumedCount > depositCount) revert Invalid();
        frozen = true;
        frozenRoot = root;
        frozenVersion = version;
        frozenConsumedCount = consumedCount;
        frozenDepositCount = depositCount;
        remainingUnconsumed = unconsumed;
        remainingSupply = supply;
        remainingWithdrawals = withdrawals;
        remainingIssuedRefunds = issuedRefunds;
    }

    /// Caller has verified the frozen-root proof and binds account, recipient
    /// and full balance. Account is shared across all valid exit batches.
    function _recordEscape(bytes32 account, bytes32 recipient, uint64 amount, bytes memory proof) internal {
        if (!frozen) revert NotFrozen();
        if (escapedAccount[account] || amount == 0 || amount > remainingSupply) revert Invalid();
        _authorizeEscape(account, recipient, amount, proof);
        escapedAccount[account] = true;
        remainingSupply -= amount;
    }

    /// Must revert unless the pinned proof authenticates this exact account,
    /// full balance and recipient under this instance's frozen root/version.
    function _authorizeEscape(bytes32 account, bytes32 recipient, uint64 amount, bytes memory proof)
        internal view virtual;

    /// Caller has authenticated the deposit's original amount and recipient.
    function _recordUnconsumedRefund(uint64 index, uint64 amount) internal {
        if (!frozen) revert NotFrozen();
        if (index < frozenConsumedCount || index >= frozenDepositCount || refundedDeposit[index]
            || amount == 0 || amount > remainingUnconsumed) revert Invalid();
        refundedDeposit[index] = true;
        remainingUnconsumed -= amount;
    }

    /// Caller verifies accepted outbox inclusion and must also share pre-freeze
    /// position and intent nullifiers with the ordinary claim path.
    function _recordOutbox(uint64 height, uint64 index, bytes32 intent, uint8 kind, uint64 amount) internal {
        if (!frozen) revert NotFrozen();
        _markOutbox(height, index, intent);
        if (amount == 0) revert Invalid();
        if (kind == 0) {
            if (amount > remainingWithdrawals) revert Invalid();
            remainingWithdrawals -= amount;
        } else if (kind == 1) {
            if (amount > remainingIssuedRefunds) revert Invalid();
            remainingIssuedRefunds -= amount;
        } else revert Invalid();
    }

    /// Use for every authenticated ordinary outbox payout before freeze too.
    function _recordPreFreezeOutbox(uint64 height, uint64 index, bytes32 intent) internal {
        if (frozen) revert Frozen();
        _markOutbox(height, index, intent);
    }

    function _markOutbox(uint64 height, uint64 index, bytes32 intent) private {
        if (height == 0 || intent == bytes32(0) || paidOutboxPosition[height][index]
            || paidOutboxIntent[intent]) revert Invalid();
        paidOutboxPosition[height][index] = true;
        paidOutboxIntent[intent] = true;
    }

    function _requiredPrincipal() internal view returns (uint256) {
        if (!frozen) revert NotFrozen();
        return uint256(remainingSupply) + remainingUnconsumed + remainingWithdrawals + remainingIssuedRefunds;
    }
}
