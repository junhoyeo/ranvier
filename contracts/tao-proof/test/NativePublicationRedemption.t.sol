// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {NativePublicationRedemption as Redemption} from "../src/NativePublicationRedemption.sol";
import {NativePublicationSettlement} from "../src/NativePublicationSettlement.sol";
import {TaoProofSettlement} from "../src/TaoProofSettlement.sol";
import {TaoProofStatement as S} from "../src/TaoProofStatement.sol";
import {NativePublicationInbox} from "../src/NativePublicationInbox.sol";
import {SP1Verifier} from "../upstream/src/v6.1.0-498/SP1VerifierGroth16.sol";
import {SP1Verifier as V60} from "../upstream/src/v6.0.0/SP1VerifierGroth16.sol";

interface VmRedemption {
    function roll(uint256) external;
    function chainId(uint256) external;
    function etch(address, bytes calldata) external;
    function deal(address, uint256) external;
    function prank(address) external;
    function expectRevert(bytes4) external;
}

// Simulated precompile controls, never evidence of Subtensor behavior. The
// mapping embeds the EVM address as its native AccountId32; the balance view
// models the unified-balance relationship the pinned spec-498 runtime
// exhibited in the recorded fixture runs: an account's native free balance in
// rao equals its EVM balance in wei divided by 1e9.
contract RedemptionMappingControl {
    function addressMapping(address a) external pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }
}

contract RedemptionBalanceControl {
    function getFreeBalance(bytes32 account) external view returns (uint256) {
        return address(uint160(uint256(account))).balance / 1e9;
    }
}

// A lying balance view: the inbox's exact-delta check must reject the deposit
// and roll the already-forwarded value back.
contract RedemptionBrokenBalanceControl {
    function getFreeBalance(bytes32) external pure returns (uint256) {
        return 7;
    }
}

// An unavailable post-forward readback: the whole deposit must revert and the
// forwarded value must roll back with it. Reads at or below the funded
// existential-deposit reserve succeed; any deposit on top fails the readback.
contract RedemptionReadbackRevertControl {
    function getFreeBalance(bytes32 account) external view returns (uint256) {
        address a = address(uint160(uint256(account)));
        require(a.balance <= 1e9, "readback unavailable");
        return a.balance / 1e9;
    }
}

/// No state with an accepted head is reachable here, because the pinned real
/// verifier rejects every proof a local test can produce. These tests are
/// therefore negative controls plus the reserve invariant at proof-free
/// states. What a real accepted v2 proof over the publication-bound public
/// values would be required to exercise:
/// - any successful claim or native payout, including the Redeemed event;
/// - exactly-once enforcement: replay of the same (height, index) or the same
///   intent after a first successful claim;
/// - post-head inclusion rejections: wrong leaf, wrong index, missing, extra,
///   or reordered siblings;
/// - undeliverable-beneficiary rejection, including this vault's own mapped
///   account and a zero source mapping;
/// - delivery-bound rejection: paid totals exceeding the accepted boundary's
///   issued withdrawals or deposit refunds;
/// - coverage-deficit rejection and the exact before/after native delta
///   around a live transfer, plus the atomic rollback of transfer, nullifiers,
///   and delivery counters together;
/// - historical-height claims against outboxes below the current head, and
///   the epoch upper bound against a real accepted epoch;
/// - the reserve identity across an accepted head advance (consumption,
///   minted supply, and issued obligations changing), which only the no-head
///   decomposition is testable now;
/// - the actual terminal pay-down: a real claim sequence draining the payable
///   principal in full, each exact-delta transfer succeeding, and held ending
///   at exactly edReserve with the account still alive;
/// - a successor publication: publishing against a proof-advanced accepted
///   head (the live read path is only negatively testable while the head is
///   the zero genesis).
contract NativePublicationRedemptionTest {
    VmRedemption constant vm = VmRedemption(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant DRIVER = 0xf24FF3a9CF04c71Dbc94D0b566f7A27B94566cac;
    bytes32 constant INSTANCE = bytes32(uint256(1));
    bytes32 constant KEY = bytes32(uint256(2));
    bytes32 constant INPUT = bytes32(uint256(3));
    bytes32 constant RECEIVER = bytes32(uint256(10));
    Redemption redemption;

    function proofSystemV61() internal pure returns (bytes32) {
        return sha256(abi.encodePacked("ranvier/proof-system/sp1-groth16/v6.1.0", bytes1(0)));
    }

    function inbox() internal view returns (NativePublicationInbox) {
        return NativePublicationInbox(address(redemption.publications()));
    }

    function setUp() public {
        vm.etch(address(0x80c), address(new RedemptionMappingControl()).code);
        vm.etch(address(0x80e), address(new RedemptionBalanceControl()).code);
        vm.chainId(42);
        vm.roll(10);
        SP1Verifier verifier = new SP1Verifier();
        redemption = new Redemption{value: 1e9}(
            INSTANCE,
            KEY,
            proofSystemV61(),
            bytes32(uint256(4)),
            bytes32(uint256(5)),
            address(verifier),
            address(verifier).codehash,
            bytes32(uint256(6)),
            0,
            0,
            2,
            5,
            4,
            1
        );
        vm.deal(DRIVER, 10e9);
    }

    function deposit(uint256 rao) internal {
        NativePublicationInbox i = inbox();
        vm.prank(DRIVER);
        i.append{value: rao * 1e9}(RECEIVER);
    }

    // The pair is born pinned: one deployment created the inbox, pinned it as
    // both records and publication source, and bound it to this vault.
    function testPairIsBornPinned() public {
        NativePublicationInbox i = inbox();
        require(address(redemption.publications()) == address(redemption.depositRecords()));
        require(address(i) != address(0) && address(i).codehash == redemption.INBOX_CODEHASH());
        require(i.VAULT() == address(redemption));
        require(i.instance() == redemption.instance() && i.vkey() == redemption.vkey());
        require(address(i.verifier()) == address(redemption.verifier()));
        require(i.epoch() == 0 && i.limit() == 4 && i.window() == 5);
        require(i.count() == 0);
        (bytes32 digest, uint128 total) = i.prefix(0);
        require(digest == 0 && total == 0);
        require(redemption.acceptedHead() == 0 && redemption.acceptedHeight() == 0);
        require(redemption.ED_RESERVE() == 1 && address(redemption).balance == 1e9);
    }

    // The existential-deposit reserve is funded exactly once at deployment,
    // never enters the inbox book, and is never claimable. At birth, with no
    // deposits, the vault sits at exactly the reserve floor: held equals
    // required equals edReserve, the same terminal state a fully depleted
    // principal ends in.
    function testEdReserveFundedAndFloored() public {
        require(redemption.ED_RESERVE() == 1 && address(redemption).balance == 1e9);
        require(inbox().count() == 0);
        Redemption.ReserveAccounting memory r = redemption.reserveAccounting();
        require(r.edReserve == 1 && r.heldPrincipal == 1 && r.requiredReserves == 1);
        require(
            r.unconsumedDeposits == 0 && r.supplyBacking == 0 && r.unpaidWithdrawals == 0 && r.unpaidDepositRefunds == 0
        );
        require(r.heldPrincipal == r.requiredReserves);
        deposit(3);
        r = redemption.reserveAccounting();
        require(r.edReserve == 1 && r.unconsumedDeposits == 3);
        require(r.heldPrincipal == 4 && r.requiredReserves == 4 && r.heldPrincipal == r.requiredReserves);
    }

    // The funding is exact: unfunded, overfunded, and zero-reserve
    // deployments all revert, so the reserve can never be ambiguous.
    // Constructor reverts surface at the creating frame, so every rejection
    // routes through the external deploy helper to sit one call deeper than
    // the expectRevert. Argument expressions are hoisted: an expectRevert is
    // consumed by the next external call, and the sha256 precompile inside
    // proofSystemV61 would spend it.
    function testEdReserveFundingIsExact() public {
        address verifier = address(redemption.verifier());
        bytes32 verifierCodehash = verifier.codehash;
        bytes32 ps = proofSystemV61();
        vm.expectRevert(Redemption.UnfundedEdReserve.selector);
        this.deploy(
            INSTANCE,
            KEY,
            ps,
            bytes32(uint256(4)),
            bytes32(uint256(5)),
            verifier,
            verifierCodehash,
            bytes32(uint256(6)),
            0,
            0,
            2,
            5,
            4,
            1
        );
        vm.expectRevert(Redemption.UnfundedEdReserve.selector);
        this.deploy{value: 2e9}(
            INSTANCE,
            KEY,
            ps,
            bytes32(uint256(4)),
            bytes32(uint256(5)),
            verifier,
            verifierCodehash,
            bytes32(uint256(6)),
            0,
            0,
            2,
            5,
            4,
            1
        );
        vm.expectRevert(Redemption.UnfundedEdReserve.selector);
        this.deploy{value: 1e9}(
            INSTANCE,
            KEY,
            ps,
            bytes32(uint256(4)),
            bytes32(uint256(5)),
            verifier,
            verifierCodehash,
            bytes32(uint256(6)),
            0,
            0,
            2,
            5,
            4,
            0
        );
    }

    // The coverage gate admits exactly the payment that leaves the funded
    // reserve: with 10 rao of principal and 7 paid, the final 3-rao claim
    // passes at edReserve + 3 and fails one rao short; nothing remains
    // payable when held is exactly the reserve. The same condition reverts
    // inside claim; paying it down to exactly edReserve needs a real
    // accepted proof.
    function testVaultPaysDownToExactlyEdReserve() public {
        deposit(10);
        require(redemption.coversPrincipal(10, 7, 1 + 3));
        require(!redemption.coversPrincipal(10, 7, 1 + 2));
        require(redemption.coversPrincipal(10, 10, 1));
        require(!redemption.coversPrincipal(10, 11, type(uint256).max));
        Redemption.ReserveAccounting memory r = redemption.reserveAccounting();
        require(r.heldPrincipal == 1 + 10 && r.heldPrincipal == r.requiredReserves);
    }

    // Deposits forward to the vault and reserves reconcile exactly at every
    // state reachable without proof: supply and issued counters are zero, so
    // the held principal must equal the reserve plus the unconsumed deposits.
    function testDepositsForwardedAndReservesReconcile() public {
        deposit(3);
        deposit(5);
        NativePublicationInbox i = inbox();
        require(i.count() == 2);
        (, uint128 total) = i.prefix(2);
        require(total == 8);
        Redemption.ReserveAccounting memory r = redemption.reserveAccounting();
        require(r.edReserve == 1 && r.unconsumedDeposits == 8);
        require(r.supplyBacking == 0 && r.unpaidWithdrawals == 0 && r.unpaidDepositRefunds == 0);
        require(r.requiredReserves == 1 + 8 && r.heldPrincipal == 1 + 8);
        require(r.heldPrincipal == r.requiredReserves);
        require(address(redemption).balance == 9e9);
    }

    function testDepositPrefixChainMatchesCanonicalDigest() public {
        NativePublicationInbox i = inbox();
        bytes32 refund = bytes32(uint256(uint160(DRIVER)));
        vm.prank(DRIVER);
        i.append{value: 3e9}(RECEIVER);
        bytes32 first = sha256(
            abi.encodePacked(
                "ranvier/tao-deposit/v1", bytes1(0), i.instance(), bytes32(0), uint64(0), RECEIVER, refund, uint64(3)
            )
        );
        (bytes32 got, uint128 total) = i.prefix(1);
        require(got == first && total == 3);
        vm.prank(DRIVER);
        i.append{value: 5e9}(RECEIVER);
        bytes32 second = sha256(
            abi.encodePacked(
                "ranvier/tao-deposit/v1", bytes1(0), i.instance(), first, uint64(1), RECEIVER, refund, uint64(5)
            )
        );
        (got, total) = i.prefix(2);
        require(got == second && total == 8);
    }

    // No accepted head exists, so the claim fails first at the fail-closed
    // gate and leaves every nullifier, counter, and balance unchanged.
    function testClaimWithoutAcceptedHeadNeverPaysOrMarks() public {
        deposit(4);
        // Provisional negative fixture: no canonical obligation leaf exists.
        S.Obligation memory leaf;
        leaf.instance = INSTANCE;
        leaf.epoch = 0;
        leaf.height = 1;
        leaf.index = 0;
        leaf.intent = hex"7c226e9fd31b7818f7aec69e97123a3f3b25b1e9029488c9ac8424ed8138290c";
        leaf.kind = 0;
        leaf.amount = 40000;
        leaf.beneficiary = 0x0101010101010101010101010101010101010101010101010101010101010101;
        vm.expectRevert(Redemption.NoAcceptedHead.selector);
        redemption.claim(leaf, new bytes32[](0));
        require(!redemption.spentPosition(1, 0) && !redemption.spentIntent(leaf.intent));
        require(redemption.paidWithdrawals() == 0 && redemption.paidRefunds() == 0);
        Redemption.ReserveAccounting memory r = redemption.reserveAccounting();
        require(r.heldPrincipal == 1 + 4 && r.heldPrincipal == r.requiredReserves);
        require(address(redemption).balance == 5e9);
    }

    // Custody enters only through the pinned inbox.
    function testUnsolicitedVaultValueRejected() public {
        (bool ok,) = address(redemption).call{value: 1e9}("");
        require(!ok && address(redemption).balance == 1e9);
        NativePublicationInbox i = inbox();
        (ok,) = address(i).call{value: 1e9}("");
        require(!ok && i.count() == 0);
        // The pre-existing funded reserve does not break the next deposit's
        // exact-delta check: the delta is differential.
        deposit(1);
        require(address(redemption).balance == 2e9 && i.count() == 1);
    }

    function testInboxRejectsNonDriverFractionalAndZeroReceiver() public {
        NativePublicationInbox i = inbox();
        vm.prank(address(0x9999));
        (bool ok,) = address(i).call{value: 1e9}(abi.encodeCall(i.append, (RECEIVER)));
        require(!ok);
        vm.prank(DRIVER);
        (ok,) = address(i).call{value: 1}(abi.encodeCall(i.append, (RECEIVER)));
        require(!ok);
        vm.prank(DRIVER);
        (ok,) = address(i).call{value: 1e9}(abi.encodeCall(i.append, (bytes32(0))));
        require(!ok);
        require(i.count() == 0 && address(redemption).balance == 1e9);
    }

    // An inexact vault native delta reverts the whole deposit, rolling the
    // forwarded value and the prefix back together.
    function testInboxRejectsInexactVaultDelta() public {
        NativePublicationInbox i = inbox();
        vm.etch(address(0x80e), address(new RedemptionBrokenBalanceControl()).code);
        vm.prank(DRIVER);
        (bool ok, bytes memory data) = address(i).call{value: 1e9}(abi.encodeCall(i.append, (RECEIVER)));
        require(!ok && bytes4(data) == NativePublicationInbox.NativeBalanceMismatch.selector);
        require(i.count() == 0 && address(redemption).balance == 1e9);
    }

    // An unavailable post-forward readback reverts the whole deposit; the
    // forwarded value and the prefix roll back together. A failed forward
    // itself moves no value, so no partial delivery can persist.
    function testReadbackFailureRollsForwardBack() public {
        NativePublicationInbox i = inbox();
        vm.etch(address(0x80e), address(new RedemptionReadbackRevertControl()).code);
        vm.prank(DRIVER);
        (bool ok,) = address(i).call{value: 1e9}(abi.encodeCall(i.append, (RECEIVER)));
        require(!ok);
        require(i.count() == 0 && address(redemption).balance == 1e9);
    }

    // Pins the publication-ID derivation a v2 guest must reproduce: domain,
    // field order, and widths. Any change alters every v2 public value and
    // requires a new guest and verification key.
    function testPublicationIdKnownAnswer() public {
        NativePublicationInbox.Publication memory p;
        p.orderedInputs = hex"202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
        p.predecessor = hex"404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
        p.epoch = 7;
        p.inputCount = 1;
        p.mode = 0;
        p.visibleCount = 3;
        p.eligibleCount = 2;
        p.height = 100;
        p.timestamp = 1000;
        p.cutoff = 98;
        bytes32 got = inbox()
            .publicationId(
                42,
                address(uint160(0x5B38Da6a701c568545dCfcB03FcB875f56beddC4)),
                hex"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                p
            );
        require(got == 0x42cb597ad9834b41dd784b1519addf50c554a066200cf505fd4d7261da09b017);
    }

    // The inbox publishes only against the paired settlement's current
    // accepted head, read live at publish time: with the head still at the
    // zero genesis, only the zero predecessor is publishable and any other
    // value reverts. The positive successor path — publishing against a
    // proof-advanced head — needs a real accepted proof.
    function testPublishFollowsPairedSettlementHead() public {
        NativePublicationInbox i = inbox();
        (bool ok,) = address(i).call(abi.encodeCall(i.publish, (INPUT, 1, bytes32(uint256(9)), 0, 0)));
        require(!ok);
        (ok,) = address(i).call(abi.encodeCall(i.publish, (INPUT, 1, bytes32(uint256(0)), 0, 0)));
        require(ok);
    }

    // The pinned real verifier rejects the empty proof after full admission
    // checks, and neither the head nor the reserves move.
    function testRejectedProofLeavesHeadAndReservesUnchanged() public {
        deposit(1);
        vm.roll(12);
        NativePublicationInbox i = inbox();
        bytes32 id = i.publish(INPUT, 1, 0, 0, 0);
        S.Statement memory s = statement();
        s.newState.depositsCount = 1;
        (s.newState.depositsDigest, s.newState.depositsCumulative) = i.prefix(1);
        s.newState.supply = 1;
        s.taoEffects = S.taoEffects(s);
        bytes memory values = redemption.publicationValues(id, s);
        (bool directOk, bytes memory directError) = address(redemption.verifier())
            .staticcall(abi.encodeWithSignature("verifyProof(bytes32,bytes,bytes)", KEY, values, bytes("")));
        (bool admitted, bytes memory errorData) =
            address(redemption).call(abi.encodeCall(NativePublicationSettlement.submitPublication, (id, s, bytes(""))));
        require(!directOk && !admitted && keccak256(directError) == keccak256(errorData));
        require(redemption.acceptedHeight() == 0 && redemption.acceptedHead() == 0);
        Redemption.ReserveAccounting memory r = redemption.reserveAccounting();
        require(r.unconsumedDeposits == 1 && r.heldPrincipal == 1 + 1 && r.heldPrincipal == r.requiredReserves);
    }

    function testLegacySubmissionStillDisabled() public {
        S.Statement memory s = statement();
        vm.expectRevert(NativePublicationSettlement.LegacySubmissionDisabled.selector);
        TaoProofSettlement(address(redemption)).submit(s, "");
    }

    function testWrongVerifierPinRejected() public {
        // Hoisted: the sha256 precompile inside proofSystemV61 would consume
        // the expectRevert, and the constructor's revert surfaces at the
        // creating frame, so the deployment routes through the helper.
        V60 oldVerifier = new V60();
        address old = address(oldVerifier);
        bytes32 oldCodehash = old.codehash;
        bytes32 ps = proofSystemV61();
        vm.expectRevert(TaoProofSettlement.UnpinnedVerifier.selector);
        this.deploy{value: 1e9}(
            INSTANCE,
            KEY,
            ps,
            bytes32(uint256(4)),
            bytes32(uint256(5)),
            old,
            oldCodehash,
            bytes32(uint256(6)),
            0,
            0,
            2,
            5,
            4,
            1
        );
    }

    /// Routes a redemption deployment through an external call so constructor
    /// reverts land one frame deeper than the expectRevert that predicts
    /// them, and forwards the exact funding value unchanged.
    function deploy(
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
    ) external payable returns (Redemption) {
        return new Redemption{value: msg.value}(
            instance_,
            vkey_,
            proofSystem_,
            executionSpec_,
            feePolicy_,
            verifier_,
            verifierCodehash_,
            genesisRoot_,
            genesisVersion_,
            inboxEpoch_,
            inboxMaturity_,
            inboxWindow_,
            inboxLimit_,
            edReserve_
        );
    }

    function testClaimAcceptsNoValue() public {
        S.Obligation memory leaf;
        leaf.instance = INSTANCE;
        leaf.height = 1;
        leaf.index = 0;
        leaf.intent = bytes32(uint256(7));
        leaf.amount = 1;
        leaf.beneficiary = 0x0101010101010101010101010101010101010101010101010101010101010101;
        (bool ok,) = address(redemption).call{value: 1e9}(abi.encodeCall(Redemption.claim, (leaf, new bytes32[](0))));
        require(!ok && address(redemption).balance == 1e9);
        require(redemption.paidWithdrawals() == 0 && redemption.paidRefunds() == 0);
    }

    function statement() internal pure returns (S.Statement memory s) {
        s.instance = INSTANCE;
        s.vkey = KEY;
        s.proofSystem = proofSystemV61();
        s.executionSpec = bytes32(uint256(4));
        s.feePolicy = bytes32(uint256(5));
        s.height = 1;
        s.inputCount = 1;
        s.orderedInputs = INPUT;
        s.preStateRoot = bytes32(uint256(6));
        s.postStateRoot = bytes32(uint256(7));
        s.taoEffects = S.taoEffects(s);
    }
}
