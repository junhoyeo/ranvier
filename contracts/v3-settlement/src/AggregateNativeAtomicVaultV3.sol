// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {AggregateAdmissionV3} from "./AggregateAdmissionV3.sol";
import {NativePublicationInboxV3} from "./NativePublicationInboxV3.sol";
import {V3Transition as V} from "tao-proof/src/V3Transition.sol";
import {TaoProofStatement as S} from "tao-proof/src/TaoProofStatement.sol";

interface AggregateMappingV3 {
    function addressMapping(address) external view returns (bytes32);
}

interface AggregateBalanceV3 {
    function getFreeBalance(bytes32) external view returns (uint256);
}

interface AggregateTransferV3 {
    function transferKeepAlive(bytes32, uint256) external;
}

/// @notice Aggregate-only native-custody vault base.
/// @dev The concrete JMT vault supplies the direct escape resolver.  This base
/// deliberately exposes only aggregate proof admission; it has no `submitV3`
/// shortcut for a direct child proof.
abstract contract AggregateNativeAtomicVaultV3 is AggregateAdmissionV3 {
    NativePublicationInboxV3 public immutable INBOX;
    uint64 public frozenInboxTail;
    bytes32 public frozenRoot;
    uint64 public frozenVersion;
    uint128 public frozenSupply;
    uint128 public paidEscapes;
    uint128 public paidUnconsumedRefunds;
    uint128 public paidWithdrawals;
    uint128 public paidIssuedRefunds;
    uint64 public immutable ED_RESERVE;

    mapping(bytes32 => bool) public escapedAccount;
    mapping(uint64 => bool) public refundedDeposit;
    mapping(uint64 => mapping(uint64 => bool)) public spentPosition;
    mapping(bytes32 => bool) public spentIntent;
    bool private claiming;

    event InboxFrozen(uint64 tail, uint64 consumed);
    event Escaped(bytes32 indexed account, bytes32 indexed recipient, uint64 amount);
    event DepositRefunded(uint64 indexed index, bytes32 indexed recipient, uint64 amount);
    event OutboxPaid(
        uint64 indexed height,
        uint64 indexed index,
        bytes32 indexed intent,
        uint8 kind,
        bytes32 recipient,
        uint64 amount
    );

    constructor(
        QueueConfig memory c,
        uint256 k,
        uint256 maxAge,
        uint256 grace,
        uint256 maxEnvelope,
        bytes32 root,
        uint64 version,
        bytes32 fullSpecSha,
        bytes memory policyBytes,
        address verifier_,
        bytes32 verifierHash,
        bytes32 aggregateVkey_,
        uint32[8] memory childVk_,
        address composer_,
        bytes32 composerHash,
        uint64 minDepositRao,
        uint64 edReserve
    )
        payable
        AggregateAdmissionV3(
            c,
            k,
            maxAge,
            grace,
            maxEnvelope,
            root,
            version,
            fullSpecSha,
            policyBytes,
            verifier_,
            verifierHash,
            aggregateVkey_,
            childVk_,
            composer_,
            composerHash
        )
    {
        if (edReserve == 0 || msg.value != uint256(edReserve) * 1e9) revert Invalid();
        ED_RESERVE = edReserve;
        INBOX = new NativePublicationInboxV3(instance, minDepositRao, address(this));
    }

    receive() external payable {
        if (msg.sender != address(INBOX)) revert Invalid();
    }

    function admissionOpen() external view returns (bool) {
        return _admissionOpen();
    }

    function submitAggregateV3(V.Transition[] calldata children, bytes[] calldata envelopes, bytes calldata proof) external {
        _submitAggregateV3(children, envelopes, proof);
    }

    function triggerEscape() external {
        _triggerEscape();
    }

    function _freezeInbox() internal override {
        frozenInboxTail = INBOX.count();
        frozenRoot = acceptedRoot;
        frozenVersion = acceptedVersion;
        frozenSupply = acceptedBoundary.supply;
        emit InboxFrozen(frozenInboxTail, acceptedBoundary.depositsCount);
    }

    /// @dev The concrete escape adapter must authenticate both the account
    /// balance and its stored recipient against this exact frozen root.
    function _resolveExit(bytes32 root, uint64 version, bytes32 account, bytes calldata witness)
        internal
        view
        virtual
        returns (bytes32, uint64);

    function claimEscape(bytes32 account, bytes calldata witness) external {
        if (!escaped || claiming || escapedAccount[account]) revert Invalid();
        claiming = true;
        (bytes32 recipient, uint64 amount) = _resolveExit(frozenRoot, frozenVersion, account, witness);
        if (recipient == bytes32(0) || amount == 0 || amount > frozenSupply - paidEscapes) revert Invalid();
        escapedAccount[account] = true;
        paidEscapes += amount;
        _transferClaim(recipient, amount);
        claiming = false;
        emit Escaped(account, recipient, amount);
    }

    /// @notice Pays a proven obligation from any accepted child height, before
    /// or after escape.  Per-height outboxes are retained during aggregate
    /// admission specifically for this path.
    function claimOutbox(S.Obligation calldata leaf, bytes32[] calldata siblings) external {
        if (
            claiming || leaf.instance != instance || leaf.height == 0 || leaf.height > acceptedHeight
                || leaf.epoch > acceptedEpoch || leaf.intent == bytes32(0) || spentPosition[leaf.height][leaf.index]
                || spentIntent[leaf.intent] || !S.verifyInclusion(outboxRoot[leaf.height], outboxCount[leaf.height], leaf, siblings)
        ) revert Invalid();
        claiming = true;
        spentPosition[leaf.height][leaf.index] = true;
        spentIntent[leaf.intent] = true;
        if (leaf.kind == 0) {
            paidWithdrawals += leaf.amount;
            if (paidWithdrawals > acceptedBoundary.issuedWithdrawals) revert Invalid();
        } else if (leaf.kind == 1) {
            paidIssuedRefunds += leaf.amount;
            if (paidIssuedRefunds > acceptedBoundary.issuedDepositRefunds) revert Invalid();
        } else {
            revert Invalid();
        }
        _transferClaim(leaf.beneficiary, leaf.amount);
        claiming = false;
        emit OutboxPaid(leaf.height, leaf.index, leaf.intent, leaf.kind, leaf.beneficiary, leaf.amount);
    }

    /// @notice Refunds an unconsumed published deposit after escape only.
    function refundUnconsumed(uint64 index, bytes32 receiver, bytes32 refund, uint64 amount) external {
        if (
            !escaped || claiming || index < acceptedBoundary.depositsCount || index >= frozenInboxTail
                || refundedDeposit[index] || receiver == bytes32(0) || refund == bytes32(0) || amount == 0
        ) revert Invalid();
        (bytes32 beforeDigest, uint128 beforeAmount) = INBOX.prefix(index);
        (bytes32 afterDigest, uint128 afterAmount) = INBOX.prefix(index + 1);
        if (
            afterAmount != beforeAmount + amount
                || afterDigest
                    != sha256(
                        abi.encodePacked(
                            "ranvier/tao-deposit/v1", bytes1(0), instance, beforeDigest, index, receiver, refund, amount
                        )
                    )
        ) revert Invalid();
        claiming = true;
        refundedDeposit[index] = true;
        paidUnconsumedRefunds += amount;
        _transferClaim(refund, amount);
        claiming = false;
        emit DepositRefunded(index, refund, amount);
    }

    function _transferClaim(bytes32 recipient, uint64 amount) private {
        bytes32 source = AggregateMappingV3(address(0x80c)).addressMapping(address(this));
        if (source == bytes32(0) || source == recipient) revert Invalid();
        uint256 beforeSource = AggregateBalanceV3(address(0x80e)).getFreeBalance(source);
        uint256 beforeRecipient = AggregateBalanceV3(address(0x80e)).getFreeBalance(recipient);
        (, uint128 principal) = INBOX.prefix(escaped ? frozenInboxTail : INBOX.count());
        uint256 paid = uint256(paidEscapes) + paidUnconsumedRefunds + paidWithdrawals + paidIssuedRefunds;
        if (paid > principal || beforeSource < uint256(ED_RESERVE) + uint256(principal) - paid + amount) revert Invalid();
        AggregateTransferV3(address(0x800)).transferKeepAlive(recipient, amount);
        uint256 afterSource = AggregateBalanceV3(address(0x80e)).getFreeBalance(source);
        if (
            afterSource + amount != beforeSource
                || AggregateBalanceV3(address(0x80e)).getFreeBalance(recipient) != beforeRecipient + amount
                || afterSource < uint256(ED_RESERVE) + uint256(principal) - paid
        ) revert Invalid();
    }

    function _validateDeposits(S.TaoBoundary memory oldB, S.TaoBoundary memory newB, uint256 anchor)
        internal
        view
        override
    {
        (bytes32 oldDigest, uint128 oldTotal) = INBOX.prefix(oldB.depositsCount);
        (bytes32 newDigest, uint128 newTotal) = INBOX.prefix(newB.depositsCount);
        if (
            oldDigest != oldB.depositsDigest || oldTotal != oldB.depositsCumulative || newDigest != newB.depositsDigest
                || newTotal != newB.depositsCumulative
        ) revert Invalid();
        uint64 count = INBOX.count();
        uint256 maturity = INBOX.maturity();
        uint64 lo;
        uint64 hi = count;
        if (anchor >= maturity) {
            uint256 cutoff = anchor - maturity;
            while (lo < hi) {
                uint64 mid = lo + (hi - lo) / 2 + 1;
                if (INBOX.prefixHeight(mid) <= cutoff) lo = mid;
                else hi = mid - 1;
            }
        }
        if (oldB.depositsCount > lo) revert Invalid();
        uint64 available = lo - oldB.depositsCount;
        uint64 cap = INBOX.limit();
        if (newB.depositsCount != oldB.depositsCount + (available < cap ? available : cap)) revert Invalid();
    }
}
