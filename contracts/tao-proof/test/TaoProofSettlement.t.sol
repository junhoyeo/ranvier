// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {ISP1Verifier} from "../src/ISP1Verifier.sol";
import {ITaoDepositRecords} from "../src/ITaoDepositRecords.sol";
import {TaoProofSettlement} from "../src/TaoProofSettlement.sol";
import {TaoProofStatement as S} from "../src/TaoProofStatement.sol";
import {SP1Verifier} from "../upstream/src/v6.0.0/SP1VerifierGroth16.sol";
import {Verifier} from "../upstream/src/v6.0.0/Groth16Verifier.sol";

interface Vm {
    function projectRoot() external view returns (string memory);
    function readFile(string calldata) external view returns (string memory);
    function parseJsonBytes(string calldata, string calldata) external pure returns (bytes memory);
    function parseJsonBytes32(string calldata, string calldata) external pure returns (bytes32);
    function expectRevert() external;
    function expectRevert(bytes4) external;
    function expectEmit(bool, bool, bool, bool) external;
}

/// TEST CONTROL ONLY: mimics the pinned upstream verifier's accept/reject
/// semantics for exactly one (vkey, publicValues) pair. It is NOT the pinned
/// upstream verifier, confers no proof authority, and must never be wired into
/// a funded deployment. It exists so the binding layer's positive path is
/// testable while the genuine guest cannot yet produce proofs locally.
contract ControlVerifier {
    error ProofInvalid();

    bytes32 public acceptedVkey;
    bytes public acceptedPublicValues;

    function pin(bytes32 vkey, bytes calldata publicValues) external {
        acceptedVkey = vkey;
        acceptedPublicValues = publicValues;
    }

    function verifyProof(bytes32 vkey, bytes calldata publicValues, bytes calldata) external view {
        if (vkey != acceptedVkey || keccak256(publicValues) != keccak256(acceptedPublicValues)) {
            revert ProofInvalid();
        }
    }
}

/// TEST CONTROL ONLY: mutable deposit records standing in for the immutable
/// L1 inbox. Real deployments pin the records code identity; this stub lets
/// tests set records the way a real inbox would have written them.
contract ControlDepositRecords is ITaoDepositRecords {
    struct Record {
        bytes32 digest;
        uint128 cumulative;
    }
    bytes32 public immutable instance;
    mapping(uint64 => Record) private records;

    constructor(bytes32 instance_) {
        instance = instance_;
        records[0] = Record(bytes32(0), 0);
    }

    function set(uint64 count, bytes32 digest, uint128 cumulative) external {
        records[count] = Record(digest, cumulative);
    }

    function prefix(uint64 count) external view returns (bytes32, uint128) {
        Record memory r = records[count];
        return (r.digest, r.cumulative);
    }
}

contract TaoProofSettlementTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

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

    function d(uint8 n) private pure returns (bytes32) {
        bytes memory b = new bytes(32);
        for (uint8 i; i < 32; ++i) {
            b[i] = bytes1(n);
        }
        return bytes32(b);
    }

    ControlVerifier control;
    ControlDepositRecords records;
    TaoProofSettlement settlement;

    function statement() private pure returns (S.Statement memory s) {
        S.Obligation[] memory out = new S.Obligation[](2);
        out[0] = S.Obligation({
            instance: 0x0101010101010101010101010101010101010101010101010101010101010101,
            epoch: 2,
            height: 1,
            index: 0,
            intent: 0,
            kind: 0,
            amount: 2,
            beneficiary: d(82)
        });
        out[1] = S.Obligation({
            instance: 0x0101010101010101010101010101010101010101010101010101010101010101,
            epoch: 2,
            height: 1,
            index: 1,
            intent: 0,
            kind: 1,
            amount: 3,
            beneficiary: d(83)
        });
        out[0].intent = S.withdrawalIntent(d(1), d(81));
        out[1].intent = S.depositRefundIntent(d(1), 0);
        s = S.Statement({
            instance: d(1),
            vkey: d(2),
            proofSystem: S.sp1Groth16V6(),
            executionSpec: d(4),
            feePolicy: d(5),
            predecessor: S.EMPTY_OUTBOX_ROOT,
            height: 1,
            epoch: 2,
            mode: 0,
            inputCount: 4,
            keptCount: 4,
            orderedInputs: d(21),
            outputs: d(22),
            taoEffects: bytes32(0),
            alphaEffects: d(23),
            preStateRoot: d(24),
            preVersion: 100,
            postStateRoot: d(25),
            postVersion: 104,
            oldState: S.TaoBoundary(0, 0, 0, 0, 0, 0, 0, 0, 0),
            newState: S.TaoBoundary(2, d(9), 8, 3, 2, 3, 1, 2, 1),
            outboxCount: 2,
            outboxRoot: S.outboxRoot(out)
        });
        s.taoEffects = S.taoEffects(s);
    }

    function wire() private {
        records = new ControlDepositRecords(d(1));
        records.set(2, d(9), 8);
        control = new ControlVerifier();
        S.Statement memory s = statement();
        control.pin(s.vkey, S.encode(s));
        settlement = new TaoProofSettlement(
            d(1),
            d(2),
            S.sp1Groth16V6(),
            d(4),
            d(5),
            address(control),
            address(control).codehash,
            address(records),
            address(records).codehash,
            d(24),
            100
        );
    }

    function deploy(
        bytes32 instance_,
        bytes32 vkey_,
        bytes32 proofSystem_,
        bytes32 executionSpec_,
        bytes32 feePolicy_,
        address verifier_,
        bytes32 verifierCodehash_,
        address records_,
        bytes32 recordsCodehash_,
        bytes32 genesisRoot_,
        uint64 genesisVersion_
    ) external returns (TaoProofSettlement) {
        return new TaoProofSettlement(
            instance_,
            vkey_,
            proofSystem_,
            executionSpec_,
            feePolicy_,
            verifier_,
            verifierCodehash_,
            records_,
            recordsCodehash_,
            genesisRoot_,
            genesisVersion_
        );
    }

    function testSubmitAcceptsAndAdvances() public {
        wire();
        S.Statement memory s = statement();
        vm.expectEmit(true, true, true, true);
        emit HeadAccepted(1, S.digest(s), 2, 2, s.outboxRoot, d(25), 104, 3);
        settlement.submit(s, "control");
        require(settlement.acceptedHeight() == 1, "height");
        require(settlement.acceptedHead() == S.digest(s), "head");
        require(settlement.acceptedEpoch() == 2, "epoch");
        require(settlement.acceptedRoot() == d(25), "root");
        require(settlement.acceptedVersion() == 104, "version");
        (uint64 count, bytes32 root) = settlement.outboxOf(1);
        require(count == 2 && root == s.outboxRoot, "outbox");
        S.TaoBoundary memory boundary = settlement.boundaryAt(1);
        require(S.equal(boundary, s.newState), "boundary");
        require(settlement.boundaryAt(0).supply == 0, "genesis boundary stays zero");
    }

    function testGenesisIsZeroAndUnprivileged() public {
        wire();
        require(settlement.boundaryAt(0).supply == 0, "zero genesis supply");
        require(settlement.acceptedRoot() == d(24), "pinned genesis root");
        require(settlement.acceptedVersion() == 100, "pinned genesis version");
        vm.expectRevert();
        settlement.outboxOf(0);
        // A first statement that does not extend the pinned genesis state
        // fails while every other field matches.
        S.Statement memory s = statement();
        s.preStateRoot = d(9);
        s.taoEffects = S.taoEffects(s);
        vm.expectRevert(TaoProofSettlement.StateRootMismatch.selector);
        settlement.submit(s, "control");
        S.Statement memory staleVersion = statement();
        staleVersion.preVersion = 101;
        staleVersion.postVersion = 105;
        staleVersion.taoEffects = S.taoEffects(staleVersion);
        vm.expectRevert(TaoProofSettlement.VersionMismatch.selector);
        settlement.submit(staleVersion, "control");
        require(settlement.acceptedHeight() == 0, "no head movement");
    }

    function testConstructorPinsIdentity() public {
        wire();
        // Hoist every argument expression: an expectRevert is consumed by the
        // next external call, and evaluating sha256/codehash inline would
        // spend it on a precompile.
        bytes32 ps = S.sp1Groth16V6();
        bytes32 wrongHash = bytes32(uint256(1));
        address cv = address(control);
        bytes32 vc = address(control).codehash;
        address rv = address(records);
        bytes32 rc = address(records).codehash;
        vm.expectRevert(TaoProofSettlement.WrongProgram.selector);
        this.deploy(bytes32(0), d(2), ps, d(4), d(5), cv, vc, rv, rc, d(24), 100);
        vm.expectRevert(TaoProofSettlement.WrongProgram.selector);
        this.deploy(d(1), bytes32(0), ps, d(4), d(5), cv, vc, rv, rc, d(24), 100);
        vm.expectRevert(TaoProofSettlement.WrongProgram.selector);
        this.deploy(d(1), d(2), bytes32(0), d(4), d(5), cv, vc, rv, rc, d(24), 100);
        vm.expectRevert(TaoProofSettlement.WrongProgram.selector);
        this.deploy(d(1), d(2), ps, bytes32(0), d(5), cv, vc, rv, rc, d(24), 100);
        vm.expectRevert(TaoProofSettlement.WrongProgram.selector);
        this.deploy(d(1), d(2), ps, d(4), bytes32(0), cv, vc, rv, rc, d(24), 100);
        // A missing, empty, or mismatched verifier code identity cannot
        // construct: without it no proof can ever be accepted here.
        vm.expectRevert(TaoProofSettlement.UnpinnedVerifier.selector);
        this.deploy(d(1), d(2), ps, d(4), d(5), address(0), wrongHash, rv, rc, d(24), 100);
        vm.expectRevert(TaoProofSettlement.UnpinnedVerifier.selector);
        this.deploy(d(1), d(2), ps, d(4), d(5), cv, bytes32(0), rv, rc, d(24), 100);
        vm.expectRevert(TaoProofSettlement.UnpinnedVerifier.selector);
        this.deploy(d(1), d(2), ps, d(4), d(5), cv, wrongHash, rv, rc, d(24), 100);
        address empty = address(0xBEEF);
        vm.expectRevert(TaoProofSettlement.UnpinnedVerifier.selector);
        this.deploy(d(1), d(2), ps, d(4), d(5), empty, wrongHash, rv, rc, d(24), 100);
        vm.expectRevert(TaoProofSettlement.UnpinnedRecords.selector);
        this.deploy(d(1), d(2), ps, d(4), d(5), cv, vc, rv, bytes32(uint256(1)), d(24), 100);
        ControlDepositRecords foreign = new ControlDepositRecords(d(7));
        vm.expectRevert(TaoProofSettlement.WrongRecordsInstance.selector);
        this.deploy(d(1), d(2), ps, d(4), d(5), cv, vc, address(foreign), address(foreign).codehash, d(24), 100);
    }

    /// A deep copy: memory struct assignment would alias the nested boundary.
    function copyBoundary(S.TaoBoundary memory b) private pure returns (S.TaoBoundary memory) {
        return S.TaoBoundary(
            b.depositsCount,
            b.depositsDigest,
            b.depositsCumulative,
            b.supply,
            b.issuedWithdrawals,
            b.issuedDepositRefunds,
            b.feeAccountTransferred,
            b.escrowDeposited,
            b.escrowRefunded
        );
    }

    function submit(TaoProofSettlement target, S.Statement calldata s) public {
        target.submit(s, "control");
    }

    function testAdmissionRejections() public {
        wire();
        // DepositsRegressed and IssuanceRegressed need a nonzero accepted
        // boundary and are covered by the chained test; the genesis old
        // boundary is all zero, so a decrease from it cannot fire.
        bytes4[20] memory selectors = [
            TaoProofSettlement.NotThisInstance.selector,
            TaoProofSettlement.WrongProgram.selector,
            TaoProofSettlement.WrongProofSystem.selector,
            TaoProofSettlement.WrongExecutionSpec.selector,
            TaoProofSettlement.WrongFeePolicy.selector,
            TaoProofSettlement.InvalidMode.selector,
            TaoProofSettlement.NotSuccessor.selector,
            TaoProofSettlement.WrongPredecessor.selector,
            TaoProofSettlement.BoundaryMismatch.selector,
            TaoProofSettlement.StateRootMismatch.selector,
            TaoProofSettlement.VersionMismatch.selector,
            TaoProofSettlement.KeptAboveInput.selector,
            TaoProofSettlement.WrongTaoEffects.selector,
            TaoProofSettlement.DepositRecordMismatch.selector,
            TaoProofSettlement.EscrowOverdrawn.selector,
            TaoProofSettlement.RefundExceedsConsumed.selector,
            TaoProofSettlement.SupplyUnderflow.selector,
            TaoProofSettlement.SupplyMismatch.selector,
            TaoProofSettlement.EmptyOutboxRoot.selector,
            TaoProofSettlement.NonemptyOutboxZeroRoot.selector
        ];
        for (uint256 i; i < selectors.length; ++i) {
            S.Statement memory s = statement();
            uint256 field = i;
            // The derived effects commitment is refreshed after every mutation
            // except the one under test: a stale effects field itself.
            if (field == 0) {
                s.instance = d(9);
            } else if (field == 1) {
                s.vkey = d(9);
            } else if (field == 2) {
                s.proofSystem = d(9);
            } else if (field == 3) {
                s.executionSpec = d(9);
            } else if (field == 4) {
                s.feePolicy = d(9);
            } else if (field == 5) {
                s.mode = 2;
            } else if (field == 6) {
                s.height = 2;
            } else if (field == 7) {
                s.predecessor = d(9);
            } else if (field == 8) {
                s.oldState.supply = 1;
            } else if (field == 9) {
                s.preStateRoot = d(9);
            } else if (field == 10) {
                s.preVersion = 101;
                s.postVersion = 105;
            } else if (field == 11) {
                s.keptCount = 5;
            } else if (field == 12) {
                s.taoEffects = d(9);
            } else if (field == 13) {
                records.set(2, d(8), 8);
            } else if (field == 14) {
                s.newState.escrowRefunded = 3;
            } else if (field == 15) {
                s.newState.issuedDepositRefunds = 12;
            } else if (field == 16) {
                s.newState.issuedWithdrawals = uint128(1) << 120;
            } else if (field == 17) {
                s.newState.supply = 4;
            } else if (field == 18) {
                s.outboxCount = 0;
            } else if (field == 19) {
                s.outboxRoot = bytes32(0);
            }
            if (field != 12) {
                s.taoEffects = S.taoEffects(s);
            }
            vm.expectRevert(selectors[i]);
            this.submit(settlement, s);
            if (field == 13) records.set(2, d(9), 8);
        }
        // Nothing advanced through any rejected statement.
        require(settlement.acceptedHeight() == 0, "no head movement");
        require(settlement.acceptedHead() == S.EMPTY_OUTBOX_ROOT, "no head digest");
    }

    function testChainedReplayEpochFeeAndEscrowRegression() public {
        wire();
        S.Statement memory first = statement();
        settlement.submit(first, "control");
        require(settlement.acceptedHeight() == 1, "first accepted");
        // Exact replay of the accepted statement is not a successor.
        vm.expectRevert(TaoProofSettlement.NotSuccessor.selector);
        settlement.submit(first, "control");
        // A genuine second transition from the accepted head: no new
        // consumption or issuance, escrow refund continues, state continues.
        S.Statement memory second = statement();
        second.height = 2;
        second.predecessor = S.digest(first);
        second.oldState = copyBoundary(first.newState);
        second.newState = copyBoundary(first.newState);
        second.newState.escrowRefunded = 2;
        second.preStateRoot = first.postStateRoot;
        second.preVersion = first.postVersion;
        second.postVersion = first.postVersion + 4;
        second.taoEffects = S.taoEffects(second);
        control.pin(second.vkey, S.encode(second));
        settlement.submit(second, "control");
        require(settlement.acceptedHeight() == 2, "second accepted");
        // Stale VM state continuity fails while every other field matches.
        S.Statement memory staleRoot = statement();
        staleRoot.height = 3;
        staleRoot.predecessor = S.digest(second);
        staleRoot.oldState = copyBoundary(second.newState);
        staleRoot.newState = copyBoundary(second.newState);
        staleRoot.preStateRoot = d(9);
        staleRoot.preVersion = second.postVersion;
        staleRoot.postVersion = second.postVersion + 4;
        staleRoot.taoEffects = S.taoEffects(staleRoot);
        control.pin(staleRoot.vkey, S.encode(staleRoot));
        vm.expectRevert(TaoProofSettlement.StateRootMismatch.selector);
        settlement.submit(staleRoot, "control");
        // Epoch regression on a third transition.
        S.Statement memory third = statement();
        third.height = 3;
        third.epoch = 1;
        third.predecessor = S.digest(second);
        third.oldState = copyBoundary(second.newState);
        third.newState = copyBoundary(second.newState);
        third.preStateRoot = second.postStateRoot;
        third.preVersion = second.postVersion;
        third.postVersion = second.postVersion + 4;
        third.taoEffects = S.taoEffects(third);
        control.pin(third.vkey, S.encode(third));
        vm.expectRevert(TaoProofSettlement.EpochRegression.selector);
        settlement.submit(third, "control");
        // Fee and escrow inflow regressions on the third transition.
        S.Statement memory feeless = statement();
        feeless.height = 3;
        feeless.predecessor = S.digest(second);
        feeless.oldState = copyBoundary(second.newState);
        feeless.newState = copyBoundary(second.newState);
        feeless.newState.feeAccountTransferred = 0;
        feeless.preStateRoot = second.postStateRoot;
        feeless.preVersion = second.postVersion;
        feeless.postVersion = second.postVersion + 4;
        feeless.taoEffects = S.taoEffects(feeless);
        control.pin(feeless.vkey, S.encode(feeless));
        vm.expectRevert(TaoProofSettlement.FeeOrEscrowRegression.selector);
        settlement.submit(feeless, "control");
        S.Statement memory escrowless = statement();
        escrowless.height = 3;
        escrowless.predecessor = S.digest(second);
        escrowless.oldState = copyBoundary(second.newState);
        escrowless.newState = copyBoundary(second.newState);
        escrowless.newState.escrowDeposited = 1;
        escrowless.preStateRoot = second.postStateRoot;
        escrowless.preVersion = second.postVersion;
        escrowless.postVersion = second.postVersion + 4;
        escrowless.taoEffects = S.taoEffects(escrowless);
        control.pin(escrowless.vkey, S.encode(escrowless));
        vm.expectRevert(TaoProofSettlement.FeeOrEscrowRegression.selector);
        settlement.submit(escrowless, "control");
        // Consumed-prefix regression: an earlier, still-valid historical
        // record cannot replace the already-accepted consumption cursor.
        records.set(1, d(4), 5);
        S.Statement memory unconsumed = statement();
        unconsumed.height = 3;
        unconsumed.predecessor = S.digest(second);
        unconsumed.oldState = copyBoundary(second.newState);
        unconsumed.newState = copyBoundary(second.newState);
        unconsumed.newState.depositsCount = 1;
        unconsumed.newState.depositsDigest = d(4);
        unconsumed.newState.depositsCumulative = 5;
        unconsumed.preStateRoot = second.postStateRoot;
        unconsumed.preVersion = second.postVersion;
        unconsumed.postVersion = second.postVersion + 4;
        unconsumed.taoEffects = S.taoEffects(unconsumed);
        control.pin(unconsumed.vkey, S.encode(unconsumed));
        vm.expectRevert(TaoProofSettlement.DepositsRegressed.selector);
        settlement.submit(unconsumed, "control");
        records.set(2, d(9), 8);
        // Issuance regression: the cumulative issued obligations cannot move
        // backwards from the accepted boundary.
        S.Statement memory unissued = statement();
        unissued.height = 3;
        unissued.predecessor = S.digest(second);
        unissued.oldState = copyBoundary(second.newState);
        unissued.newState = copyBoundary(second.newState);
        unissued.newState.issuedWithdrawals = 1;
        unissued.preStateRoot = second.postStateRoot;
        unissued.preVersion = second.postVersion;
        unissued.postVersion = second.postVersion + 4;
        unissued.taoEffects = S.taoEffects(unissued);
        control.pin(unissued.vkey, S.encode(unissued));
        vm.expectRevert(TaoProofSettlement.IssuanceRegressed.selector);
        settlement.submit(unissued, "control");
        require(settlement.acceptedHeight() == 2, "no head movement from regressions");
    }

    /// TEST CONTROL rejection: the control verifier (not the pinned upstream
    /// verifier) rejects a proof whose public values differ from the pinned
    /// statement bytes. This exercises the wiring, not proof validity.
    function testControlVerifierRejectsForeignPublicValues() public {
        wire();
        S.Statement memory s = statement();
        S.Statement memory foreign = statement();
        foreign.height = 9;
        control.pin(foreign.vkey, S.encode(foreign));
        vm.expectRevert(ControlVerifier.ProofInvalid.selector);
        settlement.submit(s, "control");
        require(settlement.acceptedHeight() == 0, "still genesis");
    }

    /// Genuine upstream verifier rejection: the real pinned SP1 Groth16
    /// verifier, deployed from the byte-pinned upstream sources, rejects the
    /// archived genuine Fibonacci proof when the settlement contract submits
    /// it against a different, admissible statement. The proof is real; the
    /// public values it commits to (ABI words 20, 6765, 10946) are not this
    /// statement's bytes, so verification fails exactly as it must.
    function testGenuineUpstreamVerifierRejectsForeignProof() public {
        wire();
        string memory fixturePath = string.concat(vm.projectRoot(), "/test/vectors/upstream-groth16-fixture.json");
        string memory fixture = vm.readFile(fixturePath);
        bytes32 fixtureVkey = vm.parseJsonBytes32(fixture, ".vkey");
        bytes memory fixturePublicValues = vm.parseJsonBytes(fixture, ".publicValues");
        bytes memory fixtureProof = vm.parseJsonBytes(fixture, ".proof");
        SP1Verifier upstream = new SP1Verifier();
        require(fixtureVkey != d(2), "fixture vkey must differ from the control vkey");
        TaoProofSettlement genuine = new TaoProofSettlement(
            d(1),
            fixtureVkey,
            S.sp1Groth16V6(),
            d(4),
            d(5),
            address(upstream),
            address(upstream).codehash,
            address(records),
            address(records).codehash,
            d(24),
            100
        );
        S.Statement memory s = statement();
        s.vkey = fixtureVkey;
        vm.expectRevert(Verifier.ProofInvalid.selector);
        genuine.submit(s, fixtureProof);
        require(genuine.acceptedHeight() == 0, "no head without a real proof");
        require(fixturePublicValues.length == 96, "fixture public values shape");
    }
}
