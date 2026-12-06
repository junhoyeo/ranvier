// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {AtomicAdmissionV3} from "./AtomicAdmissionV3.sol";
import {NativePublicationInboxV3} from "./NativePublicationInboxV3.sol";
import {V3Transition as V} from "./V3Transition.sol";
import {TaoProofStatement as S} from "../TaoProofStatement.sol";

interface MappingV3 { function addressMapping(address) external view returns (bytes32); }
interface BalanceV3 { function getFreeBalance(bytes32) external view returns (uint256); }
interface TransferV3 { function transferKeepAlive(bytes32, uint256) external; }

/// PRIVATE DEVELOPMENT ONLY. Deposit source adapts the #205 fixture to
/// permissionless deposits with a deployment-pinned minimum. There is no withdrawal, refund, or JMT escape payout. Native
/// runtime behavior, a real v3 proof and the deployment are unqualified.
/// Never deploy or fund on a public chain.
abstract contract NativeAtomicVaultV3 is AtomicAdmissionV3 {
    NativePublicationInboxV3 public immutable INBOX;
    uint64 public frozenInboxTail;
    bytes32 public frozenRoot;
    uint64 public frozenVersion;
    uint128 public frozenSupply;
    uint128 public paidEscapes;
    uint64 public immutable ED_RESERVE;
    mapping(bytes32 => bool) public escapedAccount;
    bool private claimingEscape;
    event InboxFrozen(uint64 tail, uint64 consumed);
    event Escaped(bytes32 indexed account, bytes32 indexed recipient, uint64 amount);

    constructor(QueueConfig memory c, uint256 k, uint256 maxAge, uint256 grace, uint256 maxEnvelope,
        bytes32 root, uint64 version, bytes32 spec, bytes32 instance_, address verifier_,
        bytes32 verifierHash, bytes32 vkey_, uint256 maturity, uint64 limit, uint64 minDepositRao, uint64 edReserve)
        payable
        AtomicAdmissionV3(c, k, maxAge, grace, maxEnvelope, root, version, spec, instance_, verifier_, verifierHash, vkey_)
    {
        if (edReserve == 0 || msg.value != uint256(edReserve) * 1e9) revert Invalid();
        ED_RESERVE = edReserve;
        INBOX = new NativePublicationInboxV3(instance_, maturity, limit, minDepositRao, address(this));
    }

    receive() external payable { if (msg.sender != address(INBOX)) revert Invalid(); }
    function admissionOpen() external view returns (bool) { return _admissionOpen(); }
    function submitV3(V.Transition calldata t, bytes calldata envelope, bytes calldata proof) external {
        _submitV3(t, envelope, proof);
    }
    function triggerEscape() external { _triggerEscape(); }
    function _freezeInbox() internal override {
        frozenInboxTail = INBOX.count();
        frozenRoot = acceptedRoot;
        frozenVersion = acceptedVersion;
        frozenSupply = acceptedBoundary.supply;
        emit InboxFrozen(frozenInboxTail, acceptedBoundary.depositsCount);
    }
    /// Intentionally disabled until the complete frozen-root balance and
    /// recipient resolver is integrated and independently qualified.
    function _resolveExit(bytes32 root, uint64 version, bytes32 account, bytes calldata witness)
        internal view virtual returns (bytes32, uint64);

    function claimEscape(bytes32 account, bytes calldata witness) external {
        if (!escaped || claimingEscape || escapedAccount[account]) revert Invalid();
        claimingEscape = true;
        (bytes32 recipient, uint64 amount) = _resolveExit(frozenRoot, frozenVersion, account, witness);
        if (recipient == bytes32(0) || amount == 0 || amount > frozenSupply - paidEscapes) revert Invalid();
        bytes32 source = MappingV3(address(0x80c)).addressMapping(address(this));
        if (source == bytes32(0) || source == recipient) revert Invalid();
        uint256 beforeSource = BalanceV3(address(0x80e)).getFreeBalance(source);
        uint256 beforeRecipient = BalanceV3(address(0x80e)).getFreeBalance(recipient);
        (, uint128 principal) = INBOX.prefix(frozenInboxTail);
        if (beforeSource < uint256(ED_RESERVE) + uint256(principal) - paidEscapes) revert Invalid();
        escapedAccount[account] = true;
        paidEscapes += amount;
        TransferV3(address(0x800)).transferKeepAlive(recipient, amount);
        uint256 afterSource = BalanceV3(address(0x80e)).getFreeBalance(source);
        if (afterSource + amount != beforeSource
            || BalanceV3(address(0x80e)).getFreeBalance(recipient) != beforeRecipient + amount
            || afterSource < uint256(ED_RESERVE) + uint256(principal) - paidEscapes) revert Invalid();
        claimingEscape = false;
        emit Escaped(account, recipient, amount);
    }

    function _validateDeposits(S.TaoBoundary memory oldB, S.TaoBoundary memory newB, uint256 anchor) internal view override {
        (bytes32 oldDigest, uint128 oldTotal) = INBOX.prefix(oldB.depositsCount);
        (bytes32 newDigest, uint128 newTotal) = INBOX.prefix(newB.depositsCount);
        if (oldDigest != oldB.depositsDigest || oldTotal != oldB.depositsCumulative
            || newDigest != newB.depositsDigest || newTotal != newB.depositsCumulative) revert Invalid();
        uint64 count = INBOX.count();
        uint256 maturity = INBOX.maturity();
        uint64 lo;
        uint64 hi = count;
        if (anchor >= maturity) {
            uint256 cutoff = anchor - maturity;
            while (lo < hi) {
                uint64 mid = lo + (hi - lo) / 2 + 1;
                if (INBOX.prefixHeight(mid) <= cutoff) lo = mid; else hi = mid - 1;
            }
        }
        if (oldB.depositsCount > lo) revert Invalid();
        uint64 available = lo - oldB.depositsCount;
        uint64 cap = INBOX.limit();
        if (newB.depositsCount != oldB.depositsCount + (available < cap ? available : cap)) revert Invalid();
    }
}
