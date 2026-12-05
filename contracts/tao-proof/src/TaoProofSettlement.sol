// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {ISP1Verifier} from "./ISP1Verifier.sol";
import {ITaoDepositRecords} from "./ITaoDepositRecords.sol";
import {TaoProofStatement as S} from "./TaoProofStatement.sol";

/// Fail-closed settlement wiring for the TAO payment proof. Value-free local
/// test artifact: it holds no custody, pays nothing, mints nothing, and has no
/// administrator, factory, proxy, or upgrade path. Its only authority is to
/// advance a local accepted head when a pinned verifier accepts a proof over
/// exactly the canonical statement bytes.
///
/// The constructor pins identities, not audit status: `verifierCodehash` and
/// `recordsCodehash` bind the exact deployed code bytes at those addresses
/// (checked together with a nonzero `code.length`), `vkey` binds the guest
/// program, `proofSystem` binds the proof system tag, `executionSpec` and
/// `feePolicy` bind the instance's execution and fee policies, `instance`
/// binds the independently trusted instance, and `genesisStateRoot` with
/// `genesisVersion` pin the trusted canonical VM state the first statement
/// must extend. A codehash match proves the exact code bytes, nothing more: it
/// does not by itself establish that the pinned code is the audited upstream
/// verifier or that it will never be fronted by other machinery; a funded
/// deployment must pair these pins with independently audited and qualified
/// artifacts and a reviewed deployment. Until then the only constructible
/// deployments are local test controls. The payout side remains fail-closed:
/// it pays only against a head accepted here and only for inclusion proofs it
/// verifies itself.
///
/// Nothing in this contract authorizes funds: unit tests and reference
/// admission checks cannot authorize funded claims.
contract TaoProofSettlement {
    bytes32 public immutable instance;
    bytes32 public immutable vkey;
    bytes32 public immutable proofSystem;
    bytes32 public immutable executionSpec;
    bytes32 public immutable feePolicy;
    ISP1Verifier public immutable verifier;
    ITaoDepositRecords public immutable depositRecords;

    /// Accepted head: statement digest, height, epoch, boundary, outbox, and
    /// the canonical VM state root and ledger version the next statement must
    /// extend.
    uint64 public acceptedHeight;
    bytes32 public acceptedHead;
    uint64 public acceptedEpoch;
    S.TaoBoundary public acceptedBoundary;
    bytes32 public acceptedRoot;
    uint64 public acceptedVersion;
    S.TaoBoundary private genesisBoundary;
    mapping(uint64 => S.TaoBoundary) private boundaryOf;
    mapping(uint64 => uint64) private outboxCountOf;
    mapping(uint64 => bytes32) private outboxRootOf;

    event HeadAccepted(
        uint64 indexed height,
        bytes32 statementDigest,
        uint64 epoch,
        uint64 outboxCount,
        bytes32 outboxRoot,
        bytes32 stateRoot,
        uint64 version,
        uint128 supply
    );

    error NotThisInstance();
    error WrongProgram();
    error WrongProofSystem();
    error WrongExecutionSpec();
    error WrongFeePolicy();
    error InvalidMode();
    error EpochRegression();
    error NotSuccessor();
    error WrongPredecessor();
    error BoundaryMismatch();
    error StateRootMismatch();
    error VersionMismatch();
    error KeptAboveInput();
    error WrongTaoEffects();
    error DepositRecordMismatch();
    error DepositsRegressed();
    error IssuanceRegressed();
    error FeeOrEscrowRegression();
    error EscrowOverdrawn();
    error RefundExceedsConsumed();
    error SupplyUnderflow();
    error SupplyMismatch();
    error EmptyOutboxRoot();
    error NonemptyOutboxZeroRoot();
    error UnpinnedVerifier();
    error UnpinnedRecords();
    error WrongRecordsInstance();

    constructor(
        bytes32 instance_,
        bytes32 vkey_,
        bytes32 proofSystem_,
        bytes32 executionSpec_,
        bytes32 feePolicy_,
        address verifier_,
        bytes32 verifierCodehash_,
        address depositRecords_,
        bytes32 recordsCodehash_,
        bytes32 genesisStateRoot_,
        uint64 genesisVersion_
    ) {
        if (
            instance_ == bytes32(0) || vkey_ == bytes32(0) || proofSystem_ == bytes32(0) || executionSpec_ == bytes32(0)
                || feePolicy_ == bytes32(0)
        ) {
            revert WrongProgram();
        }
        // Without a pinned, nonzero verifier code identity no proof can ever
        // be accepted by this deployment. Code presence is checked explicitly:
        // an empty account, an EOA, or missing code is never a verifier.
        if (
            verifier_ == address(0) || verifierCodehash_ == bytes32(0) || verifier_.code.length == 0
                || verifier_.codehash != verifierCodehash_
        ) {
            revert UnpinnedVerifier();
        }
        if (
            depositRecords_ == address(0) || recordsCodehash_ == bytes32(0) || depositRecords_.code.length == 0
                || depositRecords_.codehash != recordsCodehash_
        ) {
            revert UnpinnedRecords();
        }
        instance = instance_;
        vkey = vkey_;
        proofSystem = proofSystem_;
        executionSpec = executionSpec_;
        feePolicy = feePolicy_;
        verifier = ISP1Verifier(verifier_);
        depositRecords = ITaoDepositRecords(depositRecords_);
        if (depositRecords.instance() != instance_) {
            revert WrongRecordsInstance();
        }
        // Genesis head: height zero, empty-outbox digest, zero boundary. The
        // funded instance is zero-genesis; a nonzero genesis boundary is never
        // constructible here. Test-genesis supply comparisons belong to the
        // accounting model, not this wiring.
        acceptedHead = S.EMPTY_OUTBOX_ROOT;
        genesisBoundary = S.TaoBoundary({
            depositsCount: 0,
            depositsDigest: bytes32(0),
            depositsCumulative: 0,
            supply: 0,
            issuedWithdrawals: 0,
            issuedDepositRefunds: 0,
            feeAccountTransferred: 0,
            escrowDeposited: 0,
            escrowRefunded: 0
        });
        acceptedBoundary = genesisBoundary;
        acceptedRoot = genesisStateRoot_;
        acceptedVersion = genesisVersion_;
    }

    /// The outbox of an accepted height, for the fail-closed payout side.
    function outboxOf(uint64 height) external view returns (uint64 count, bytes32 root) {
        require(height <= acceptedHeight && height != 0, "no accepted head at height");
        return (outboxCountOf[height], outboxRootOf[height]);
    }

    /// The boundary of an accepted height (height zero is genesis).
    function boundaryAt(uint64 height) external view returns (S.TaoBoundary memory) {
        require(height <= acceptedHeight, "no accepted head at height");
        return height == 0 ? genesisBoundary : boundaryOf[height];
    }

    /// Submit one transition. The proof must verify under the pinned program
    /// key over exactly the canonical statement bytes. Every admission check
    /// runs before the verifier call, and the head, including the canonical
    /// VM state root and version, advances only after the pinned verifier
    /// accepts. A rejected statement leaves all state unchanged; a replay
    /// fails as a non-successor.
    function submit(S.Statement calldata s, bytes calldata proof) external virtual {
        bytes memory publicValues = S.encode(s);
        _admit(s);
        // The one authority gate: the pinned verifier over the pinned key and
        // the exact public values. Upstream reverts ProofInvalid() on failure.
        verifier.verifyProof(vkey, publicValues, proof);
        _advance(s, sha256(publicValues));
    }

    /// All necessary admission checks; necessary, never sufficient without the
    /// pinned verifier call. Mirrors `tao_statement::Admission::check`.
    function _admit(S.Statement calldata s) internal view {
        if (s.instance != instance) revert NotThisInstance();
        if (s.vkey != vkey) revert WrongProgram();
        if (s.proofSystem != proofSystem) revert WrongProofSystem();
        if (s.executionSpec != executionSpec) revert WrongExecutionSpec();
        if (s.feePolicy != feePolicy) revert WrongFeePolicy();
        if (s.mode > 1) revert InvalidMode();
        if (s.epoch < acceptedEpoch) revert EpochRegression();
        if (s.height != acceptedHeight + 1) revert NotSuccessor();
        if (s.predecessor != acceptedHead) revert WrongPredecessor();
        if (!S.equal(s.oldState, acceptedBoundary)) revert BoundaryMismatch();
        // Continuity of the canonical VM state chain, including the first
        // transition, which extends the pinned genesis root and version.
        if (s.preStateRoot != acceptedRoot) revert StateRootMismatch();
        if (s.preVersion != acceptedVersion) revert VersionMismatch();
        if (s.keptCount > s.inputCount) revert KeptAboveInput();
        if (s.postVersion != s.preVersion + s.keptCount) revert VersionMismatch();
        if (s.taoEffects != S.taoEffects(s)) revert WrongTaoEffects();

        (bytes32 oldDigest, uint128 oldCumulative) = depositRecords.prefix(s.oldState.depositsCount);
        if (oldDigest != s.oldState.depositsDigest || oldCumulative != s.oldState.depositsCumulative) {
            revert DepositRecordMismatch();
        }
        (bytes32 newDigest, uint128 newCumulative) = depositRecords.prefix(s.newState.depositsCount);
        if (newDigest != s.newState.depositsDigest || newCumulative != s.newState.depositsCumulative) {
            revert DepositRecordMismatch();
        }

        S.TaoBoundary memory oldState = s.oldState;
        S.TaoBoundary memory newState = s.newState;
        if (
            newState.depositsCount < oldState.depositsCount || newState.depositsCumulative < oldState.depositsCumulative
        ) {
            revert DepositsRegressed();
        }
        if (
            newState.issuedWithdrawals < oldState.issuedWithdrawals
                || newState.issuedDepositRefunds < oldState.issuedDepositRefunds
        ) {
            revert IssuanceRegressed();
        }
        if (
            newState.feeAccountTransferred < oldState.feeAccountTransferred
                || newState.escrowDeposited < oldState.escrowDeposited
                || newState.escrowRefunded < oldState.escrowRefunded
        ) {
            revert FeeOrEscrowRegression();
        }
        if (newState.escrowRefunded > newState.escrowDeposited || oldState.escrowRefunded > oldState.escrowDeposited) {
            revert EscrowOverdrawn();
        }
        // Conservation, mirroring tao_reserves: the newly consumed rao splits
        // exactly into minted supply and refund obligations, and proven
        // withdrawals leave supply. Checked u128 math reverts on underflow.
        uint128 consumed = newState.depositsCumulative - oldState.depositsCumulative;
        uint128 refunds = newState.issuedDepositRefunds - oldState.issuedDepositRefunds;
        uint128 withdrawals = newState.issuedWithdrawals - oldState.issuedWithdrawals;
        if (refunds > consumed) revert RefundExceedsConsumed();
        uint128 minted = consumed - refunds;
        if (withdrawals > oldState.supply + minted) revert SupplyUnderflow();
        uint128 supply = oldState.supply + minted - withdrawals;
        if (supply != newState.supply) revert SupplyMismatch();
        if (s.outboxCount == 0 && s.outboxRoot != S.EMPTY_OUTBOX_ROOT) revert EmptyOutboxRoot();
        if (s.outboxCount != 0 && s.outboxRoot == S.EMPTY_OUTBOX_ROOT) {
            revert NonemptyOutboxZeroRoot();
        }
    }

    function _advance(S.Statement calldata s, bytes32 statementDigest) internal {
        acceptedHeight = s.height;
        acceptedHead = statementDigest;
        acceptedEpoch = s.epoch;
        acceptedBoundary = s.newState;
        acceptedRoot = s.postStateRoot;
        acceptedVersion = s.postVersion;
        boundaryOf[s.height] = s.newState;
        outboxCountOf[s.height] = s.outboxCount;
        outboxRootOf[s.height] = s.outboxRoot;
        emit HeadAccepted(
            s.height,
            statementDigest,
            s.epoch,
            s.outboxCount,
            s.outboxRoot,
            s.postStateRoot,
            s.postVersion,
            s.newState.supply
        );
    }
}
