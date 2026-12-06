// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {AtomicAdmissionV3} from "./AtomicAdmissionV3.sol";
import {NativePublicationInboxV3} from "./NativePublicationInboxV3.sol";
import {V3Transition as V} from "./V3Transition.sol";
import {TaoProofStatement as S} from "../TaoProofStatement.sol";

/// PRIVATE DEVELOPMENT ONLY. Deposit source adapts the #205 fixture to
/// permissionless deposits with a deployment-pinned minimum. There is no withdrawal, refund, or JMT escape payout. Native
/// runtime behavior, a real v3 proof and the deployment are unqualified.
/// Never deploy or fund on a public chain.
contract NativeAtomicVaultV3 is AtomicAdmissionV3 {
    NativePublicationInboxV3 public immutable INBOX;
    uint64 public frozenInboxTail;
    event InboxFrozen(uint64 tail, uint64 consumed);

    constructor(QueueConfig memory c, uint256 k, uint256 maxAge, uint256 grace, uint256 maxEnvelope,
        bytes32 root, uint64 version, bytes32 spec, bytes32 instance_, address verifier_,
        bytes32 verifierHash, bytes32 vkey_, uint64 inboxEpoch, uint256 maturity, uint256 window, uint64 limit, uint64 minDepositRao)
        AtomicAdmissionV3(c, k, maxAge, grace, maxEnvelope, root, version, spec, instance_, verifier_, verifierHash, vkey_)
    {
        INBOX = new NativePublicationInboxV3(instance_, vkey_, verifier_, verifierHash, inboxEpoch,
            maturity, window, limit, minDepositRao, address(this));
    }

    receive() external payable { if (msg.sender != address(INBOX)) revert Invalid(); }
    function admissionOpen() external view returns (bool) { return _admissionOpen(); }
    function submitV3(V.Transition calldata t, bytes calldata envelope, bytes calldata proof) external {
        _submitV3(t, envelope, proof);
    }
    function triggerEscape() external { _triggerEscape(); }
    function _freezeInbox() internal override {
        frozenInboxTail = INBOX.count();
        emit InboxFrozen(frozenInboxTail, acceptedBoundary.depositsCount);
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
