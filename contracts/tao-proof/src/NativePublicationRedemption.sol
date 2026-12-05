// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {NativePublicationSettlement} from "./NativePublicationSettlement.sol";
import {TaoProofStatement as S} from "./TaoProofStatement.sol";
import {NativePublicationInbox, InboxMapping498, InboxBalance498} from "./NativePublicationInbox.sol";

interface Transfer498 {
    function transferKeepAlive(bytes32, uint256) external;
}

/// The inbox-side view the redemption vault reads at claim time. Mirrors the
/// #140 claim-inbox interface.
interface RedemptionInbox {
    function instance() external view returns (bytes32);
    function VAULT() external view returns (address);
    function count() external view returns (uint64);
    function prefix(uint64 count_) external view returns (bytes32, uint128);
}

/// Pins a constructor-deployed inbox as both the deposit-records source and
/// the publication source of the settlement, so the custody pair is born
/// pinned in one deployment instead of a caller-supplied records pin.
abstract contract NativePublicationInboxSettlement is NativePublicationSettlement {
    constructor(
        bytes32 instance_,
        bytes32 vkey_,
        bytes32 proofSystem_,
        bytes32 executionSpec_,
        bytes32 feePolicy_,
        address verifier_,
        bytes32 verifierCodehash_,
        address inbox_,
        bytes32 genesisRoot_,
        uint64 genesisVersion_
    )
        NativePublicationSettlement(
            instance_,
            vkey_,
            proofSystem_,
            executionSpec_,
            feePolicy_,
            verifier_,
            verifierCodehash_,
            inbox_,
            address(inbox_).codehash,
            genesisRoot_,
            genesisVersion_
        )
    {}
}

/// The redemption side of the #181 same-chain admission: it pays native TAO
/// for one outbox leaf of an accepted head exactly once. Value-free local
/// artifact: no state reachable without a real accepted v2 proof moves value
/// through the claim path, and no test here produces a positive acceptance or
/// payout. No admin, mint, factory, proxy, or upgrade path exists.
///
/// Custody is the born-pinned pair with the inbox this contract deploys: the
/// inbox receives driver deposits, forwards them here, and records the ordered
/// prefix and publications the inherited admission reads; the pinned pair is
/// the same code the deposits enter, so reserves reconcile as held native
/// principal = existential-deposit reserve + unconsumed deposits + supply +
/// unpaid withdrawals and deposit refunds. That reserve is funded exactly
/// once by the deployment value as an immutable rao amount read from the
/// pinned spec, is never deposit principal, and is never claimable, so the
/// final claim of the fully depleted principal pays in full and the account
/// keeps exactly the reserve. The vault accepts value only from the pinned
/// inbox (plus that one constructor funding), so its native principal can
/// only be the reserve plus the recorded deposit stream minus paid claims.
contract NativePublicationRedemption is NativePublicationInboxSettlement {
    address private constant MAPPING_PRECOMPILE = address(0x80c);
    address private constant BALANCE_PRECOMPILE = address(0x80e);
    address private constant TRANSFER_PRECOMPILE = address(0x800);
    uint256 private constant WEI_PER_RAO = 1e9;

    /// Runtime codehash of the deployed inbox half of the pair.
    bytes32 public immutable INBOX_CODEHASH;

    /// Separately funded, never-claimable existential-deposit reserve, in
    /// rao. Funded exactly once by the deployment value and never part of the
    /// inbox's deposit principal.
    uint64 public immutable ED_RESERVE;

    mapping(uint64 => mapping(uint64 => bool)) public spentPosition;
    mapping(bytes32 => bool) public spentIntent;
    uint128 public paidWithdrawals;
    uint128 public paidRefunds;

    struct ReserveAccounting {
        uint256 heldPrincipal;
        uint256 edReserve;
        uint256 unconsumedDeposits;
        uint256 supplyBacking;
        uint256 unpaidWithdrawals;
        uint256 unpaidDepositRefunds;
        uint256 requiredReserves;
    }

    event Redeemed(
        uint64 indexed height,
        uint64 indexed index,
        bytes32 indexed intent,
        uint8 kind,
        uint64 amount,
        bytes32 beneficiary
    );

    error InvalidClaim();
    error NoAcceptedHead();
    error NativeMismatch();
    error InsufficientBacking();
    error NotInbox();
    error UnpinnedInbox();
    error UnfundedEdReserve();

    constructor(
        bytes32 instance_,
        bytes32 vkey_,
        bytes32 proofSystem_,
        bytes32 executionSpec_,
        bytes32 feePolicy_,
        address verifier_,
        bytes32 verifierCodehash_,
        bytes32 genesisRoot_,
        uint64 genesisVersion_,
        uint64 inboxEpoch_,
        uint256 inboxMaturity_,
        uint256 inboxWindow_,
        uint64 inboxLimit_,
        uint64 edReserve_
    )
        payable
        NativePublicationInboxSettlement(
            instance_,
            vkey_,
            proofSystem_,
            executionSpec_,
            feePolicy_,
            verifier_,
            verifierCodehash_,
            address(
                _deployInbox(
                    instance_,
                    vkey_,
                    verifier_,
                    verifierCodehash_,
                    inboxEpoch_,
                    inboxMaturity_,
                    inboxWindow_,
                    inboxLimit_
                )
            ),
            genesisRoot_,
            genesisVersion_
        )
    {
        // One exact funding of the existential-deposit reserve: the rao
        // amount read from the pinned spec's runtime, never deposit
        // principal, never payable through a claim.
        if (edReserve_ == 0 || msg.value != uint256(edReserve_) * WEI_PER_RAO) revert UnfundedEdReserve();
        ED_RESERVE = edReserve_;
        INBOX_CODEHASH = address(publications).codehash;
        if (RedemptionInbox(address(publications)).VAULT() != address(this)) revert UnpinnedInbox();
    }

    /// Deploys the custody pair's inbox half with this vault as its only
    /// forwarding target and as the publication predecessor source: the inbox
    /// reads this settlement's accepted head live at publish time, so
    /// publications extend the proven chain from the zero genesis. Only this
    /// deployment creates the inbox: its ledger starts empty and no
    /// caller-selected records source exists.
    function _deployInbox(
        bytes32 instance_,
        bytes32 vkey_,
        address verifier_,
        bytes32 verifierCodehash_,
        uint64 epoch_,
        uint256 maturity_,
        uint256 window_,
        uint64 limit_
    ) private returns (NativePublicationInbox) {
        return new NativePublicationInbox(
            instance_, vkey_, verifier_, verifierCodehash_, epoch_, maturity_, window_, limit_, address(this)
        );
    }

    /// Custody enters only as an exact forwarded deposit from the pinned
    /// inbox, on top of the constructor's one existential-deposit funding.
    /// Unsolicited value is rejected so the vault's native principal stays the
    /// reserve plus the recorded deposit stream minus paid claims; forced
    /// external credit that bypasses receive (self-destruct style) can only
    /// create surplus, never a payable claim.
    receive() external payable {
        if (msg.sender != address(publications)) revert NotInbox();
    }

    /// The reserve reconciliation, decomposed exactly as the custody
    /// invariant: held native principal = existential-deposit reserve +
    /// unconsumed deposits + supply + unpaid withdrawals and deposit refunds.
    /// The identity follows from the inherited admission-side conservation
    /// check, under which consumed rao splits into minted supply, issued
    /// deposit refunds, and issued withdrawals; fee and escrow flows live
    /// inside the represented supply and are not separate vault obligations.
    /// The reserve term is the deployment-funded, never-claimable
    /// existential-deposit floor, so equality holds at every level of
    /// depletion, down to the terminal state where held is exactly the
    /// reserve; the claim path enforces the same condition fail-closed.
    function reserveAccounting() external view returns (ReserveAccounting memory) {
        RedemptionInbox inbox_ = RedemptionInbox(address(publications));
        (, uint128 deposited) = inbox_.prefix(inbox_.count());
        ReserveAccounting memory r;
        r.edReserve = uint256(ED_RESERVE);
        r.unconsumedDeposits = uint256(deposited) - uint256(acceptedBoundary.depositsCumulative);
        r.supplyBacking = uint256(acceptedBoundary.supply);
        r.unpaidWithdrawals = uint256(acceptedBoundary.issuedWithdrawals) - uint256(paidWithdrawals);
        r.unpaidDepositRefunds = uint256(acceptedBoundary.issuedDepositRefunds) - uint256(paidRefunds);
        r.requiredReserves =
            r.edReserve + r.unconsumedDeposits + r.supplyBacking + r.unpaidWithdrawals + r.unpaidDepositRefunds;
        r.heldPrincipal = InboxBalance498(BALANCE_PRECOMPILE)
            .getFreeBalance(InboxMapping498(MAPPING_PRECOMPILE).addressMapping(address(this)));
        return r;
    }

    /// Whether a vault native free balance of `actual` rao covers the
    /// remaining payable principal on top of the retained existential-deposit
    /// reserve. Read-only probe of the exact condition the claim path
    /// reverts on; no state can change through it.
    function coversPrincipal(uint256 principal, uint256 paid, uint256 actual) external view returns (bool) {
        return _covered(principal, paid, actual);
    }

    /// Pays one outbox leaf of an accepted head exactly once, with the #140
    /// claim checks on this contract's own accepted state. The beneficiary is
    /// the raw AccountId32 inside the proven leaf; the caller cannot
    /// substitute one, including this vault's own mapped account. Every check
    /// fails closed, and a revert anywhere rolls the nullifiers, the delivery
    /// counters, and the native transfer back together.
    function claim(S.Obligation calldata leaf, bytes32[] calldata siblings) external {
        if (acceptedHead == S.EMPTY_OUTBOX_ROOT) revert NoAcceptedHead();
        if (
            address(publications).code.length == 0 || address(publications).codehash != INBOX_CODEHASH
                || RedemptionInbox(address(publications)).instance() != instance
                || RedemptionInbox(address(publications)).VAULT() != address(this)
        ) revert InvalidClaim();
        if (leaf.instance != instance || leaf.height == 0 || leaf.height > acceptedHeight || leaf.epoch > acceptedEpoch)
        {
            revert InvalidClaim();
        }
        (uint64 count, bytes32 root) = this.outboxOf(leaf.height);
        if (!S.verifyInclusion(root, count, leaf, siblings)) revert InvalidClaim();
        if (spentPosition[leaf.height][leaf.index] || spentIntent[leaf.intent]) revert InvalidClaim();
        bytes32 source = InboxMapping498(MAPPING_PRECOMPILE).addressMapping(address(this));
        if (source == bytes32(0) || source == leaf.beneficiary) revert InvalidClaim();
        uint256 beforeSource = InboxBalance498(BALANCE_PRECOMPILE).getFreeBalance(source);
        uint256 beforeRecipient = InboxBalance498(BALANCE_PRECOMPILE).getFreeBalance(leaf.beneficiary);
        _checkBacking(beforeSource);
        _recordDelivery(leaf.kind, leaf.amount);
        spentPosition[leaf.height][leaf.index] = true;
        spentIntent[leaf.intent] = true;
        Transfer498(TRANSFER_PRECOMPILE).transferKeepAlive(leaf.beneficiary, leaf.amount);
        uint256 afterSource = InboxBalance498(BALANCE_PRECOMPILE).getFreeBalance(source);
        if (
            afterSource + leaf.amount != beforeSource
                || InboxBalance498(BALANCE_PRECOMPILE).getFreeBalance(leaf.beneficiary) != beforeRecipient + leaf.amount
        ) revert NativeMismatch();
        _checkBacking(afterSource);
        emit Redeemed(leaf.height, leaf.index, leaf.intent, leaf.kind, leaf.amount, leaf.beneficiary);
    }

    /// The cumulative delivered total for one kind must never exceed the
    /// accepted boundary's issued total for that kind.
    function _recordDelivery(uint8 kind, uint64 amount) private {
        if (kind == 0) {
            paidWithdrawals += amount;
            if (paidWithdrawals > acceptedBoundary.issuedWithdrawals) revert InvalidClaim();
        } else {
            paidRefunds += amount;
            if (paidRefunds > acceptedBoundary.issuedDepositRefunds) revert InvalidClaim();
        }
    }

    /// Fail-closed solvency: the vault's native free balance must cover the
    /// inbox's complete recorded principal minus everything already paid, on
    /// top of the existential-deposit reserve the account must retain. The
    /// complete prefix includes deposits not yet consumed by an accepted head;
    /// surplus balance never adds payable principal. The reserve term is what
    /// lets the final claim pay in full and leaves exactly the reserve.
    function _checkBacking(uint256 actual) private view {
        RedemptionInbox inbox_ = RedemptionInbox(address(publications));
        (, uint128 principal) = inbox_.prefix(inbox_.count());
        if (!_covered(uint256(principal), uint256(paidWithdrawals) + uint256(paidRefunds), actual)) {
            revert InsufficientBacking();
        }
    }

    function _covered(uint256 principal, uint256 paid, uint256 actual) private view returns (bool) {
        if (paid > principal) return false;
        return actual >= uint256(ED_RESERVE) + (principal - paid);
    }
}
