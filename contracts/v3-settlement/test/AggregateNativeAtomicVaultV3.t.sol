// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {AggregateAdmissionV3} from "../src/AggregateAdmissionV3.sol";
import {AggregateNativeAtomicVaultV3} from "../src/AggregateNativeAtomicVaultV3.sol";
import {AggregateNativeJmtVaultV3} from "../src/AggregateNativeJmtVaultV3.sol";
import {AggregateComposerV3} from "../src/AggregateComposerV3.sol";
import {TaoExitProfileV3} from "../src/TaoExitProfileV3.sol";
import {V3Aggregate as A} from "tao-proof/src/V3Aggregate.sol";
import {V3Transition as V} from "tao-proof/src/V3Transition.sol";
import {TaoProofStatement as S} from "tao-proof/src/TaoProofStatement.sol";

/// @dev Local test controls only.  They do not establish native-precompile
/// behavior on Subtensor, Groth16 verification, or a qualified payout path.
interface AggregateVm {
    function getNonce(address) external view returns (uint64);
    function computeCreateAddress(address, uint256) external pure returns (address);
    function roll(uint256) external;
    function chainId(uint256) external;
    function prank(address, address) external;
    function prank(address) external;
    function etch(address, bytes calldata) external;
    function deal(address, uint256) external;
}

contract AggregateMappingMock {
    function addressMapping(address account) external pure returns (bytes32) {
        if (account == address(0)) return bytes32(0);
        return bytes32((uint256(1) << 200) | uint256(uint160(account)));
    }
}

contract AggregateBalanceMock {
    function getFreeBalance(bytes32 account) external view returns (uint256) {
        return address(uint160(uint256(account))).balance / 1e9;
    }
}

contract AggregateTransferMock {
    function transferKeepAlive(bytes32 recipient, uint256 amount) external {
        AggregateVm vm = AggregateVm(address(uint160(uint256(keccak256("hevm cheat code")))));
        address target = address(uint160(uint256(recipient)));
        vm.deal(msg.sender, msg.sender.balance - amount * 1e9);
        vm.deal(target, target.balance + amount * 1e9);
    }
}

/// @dev Deliberately calls back into the vault during a transfer.  The vault
/// must reject that nested claim before the mock applies its balance delta.
contract AggregateReentrantTransferMock {
    function transferKeepAlive(bytes32 recipient, uint256 amount) external {
        bytes32 secondAccount = bytes32(uint256(2));
        (bool reentered,) = msg.sender.call(
            abi.encodeWithSignature("claimEscape(bytes32,bytes)", secondAccount, abi.encode(secondAccount, uint64(4)))
        );
        require(!reentered, "reentrant claim accepted");

        AggregateVm vm = AggregateVm(address(uint160(uint256(keccak256("hevm cheat code")))));
        address target = address(uint160(uint256(recipient)));
        vm.deal(msg.sender, msg.sender.balance - amount * 1e9);
        vm.deal(target, target.balance + amount * 1e9);
    }
}

/// @dev A transfer that fails outright.
contract AggregateRevertTransferMock {
    function transferKeepAlive(bytes32, uint256) external pure {
        revert("transfer");
    }
}

/// @dev A transfer that returns without moving any balance.
contract AggregateNoopTransferMock {
    function transferKeepAlive(bytes32, uint256) external pure {}
}

/// @dev Test-only tampered inbox record: the digests are the real ones, but
/// the prefix total after `index` advances by one more rao than the amount
/// that digest authenticates.  Its code replaces the real inbox code at the
/// same address; storage is not used.
contract AggregateInconsistentInboxMock {
    bytes32 private immutable BEFORE_DIGEST;
    uint128 private immutable BEFORE_TOTAL;
    bytes32 private immutable AFTER_DIGEST;
    uint128 private immutable AFTER_TOTAL;
    bytes32 private immutable TAIL_DIGEST;
    uint128 private immutable TAIL_TOTAL;
    uint64 private immutable INDEX;

    constructor(address inbox, uint64 index, uint64 tail) {
        INDEX = index;
        (BEFORE_DIGEST, BEFORE_TOTAL) = AggregateInboxPrefix(inbox).prefix(index);
        (AFTER_DIGEST, AFTER_TOTAL) = AggregateInboxPrefix(inbox).prefix(index + 1);
        AFTER_TOTAL += 1;
        (TAIL_DIGEST, TAIL_TOTAL) = AggregateInboxPrefix(inbox).prefix(tail);
    }

    function prefix(uint64 n) external view returns (bytes32, uint128) {
        if (n == INDEX) return (BEFORE_DIGEST, BEFORE_TOTAL);
        if (n == INDEX + 1) return (AFTER_DIGEST, AFTER_TOTAL);
        return (TAIL_DIGEST, TAIL_TOTAL);
    }
}

interface AggregateInboxPrefix {
    function prefix(uint64) external view returns (bytes32, uint128);
}

/// @dev Mock verifier for L1 plumbing only.  It accepts no synthetic proof as
/// a cryptographic proof; it merely checks that the contract supplied the
/// expected canonical aggregate public values.
contract AggregateVerifierMock {
    bytes32 public expectedHash;
    bool public strict;

    function expect(bytes32 expectedHash_) external {
        expectedHash = expectedHash_;
        strict = true;
    }

    function verifyProof(bytes32 key, bytes calldata values, bytes calldata proof) external view {
        require(key == bytes32(uint256(4)), "wrong key");
        require(proof.length == 0, "mock proof rejected");
        if (strict) require(sha256(values) == expectedHash, "wrong aggregate values");
    }
}

/// @dev A test-only resolver.  Production deployment uses
/// `AggregateNativeJmtVaultV3` and its pinned deployed resolver instead.
contract AggregateTestVault is AggregateNativeAtomicVaultV3 {
    constructor(QueueConfig memory config, address verifier_, uint32[8] memory childVk_, address composer_)
        payable
        AggregateNativeAtomicVaultV3(
            config,
            2,
            100,
            1,
            1000,
            bytes32(uint256(1)),
            0,
            bytes32(uint256(2)),
            hex"000001020304050800000000000000004001000000000000100000000000000001000000000000",
            verifier_,
            verifier_.codehash,
            bytes32(uint256(4)),
            childVk_,
            composer_,
            composer_.codehash,
            2,
            1
        )
    {}

    function _resolveExit(bytes32 root, uint64 version, bytes32 account, bytes calldata witness)
        internal
        view
        override
        returns (bytes32 recipient, uint64 amount)
    {
        if (
            root != frozenRoot || version != frozenVersion
                || keccak256(witness) != keccak256(abi.encode(account, uint64(4)))
        ) revert Invalid();
        return (bytes32(uint256(uint160(address(0x555)))), 4);
    }
}

/// @notice Aggregate-admission regression coverage using a mock verifier and
/// mock native precompiles.  These tests establish calldata/context/rollback
/// plumbing only.  They are not a Groth16 or native-payout qualification.
contract AggregateNativeAtomicVaultV3Test {
    AggregateVm private constant VM = AggregateVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address private constant SUBMITTER = address(0x123);
    bytes private constant POLICY = hex"000001020304050800000000000000004001000000000000100000000000000001000000000000";

    AggregateTestVault private vault;
    AggregateVerifierMock private verifier;
    AggregateComposerV3 private composer;

    receive() external payable {}

    function setUp() public {
        VM.chainId(42);
        VM.roll(100);
        VM.etch(address(0x80c), address(new AggregateMappingMock()).code);
        VM.etch(address(0x80e), address(new AggregateBalanceMock()).code);
        VM.etch(address(0x800), address(new AggregateTransferMock()).code);

        verifier = new AggregateVerifierMock();
        composer = new AggregateComposerV3();
        uint32[8] memory childVk;
        childVk[0] = 1;
        AggregateAdmissionV3.QueueConfig memory config = _queueConfig();
        VM.deal(address(this), 100 ether);
        vault = new AggregateTestVault{value: 1e9}(config, address(verifier), childVk, address(composer));
    }

    function testBootstrapClosesIntakeAndNormalSingletonIsAllowed() public {
        require(!vault.admissionOpen(), "unbound intake open");

        address depositor = address(0x111);
        VM.deal(depositor, 2e9);
        VM.prank(depositor);
        (bool deposited,) = address(vault.INBOX()).call{value: 2e9}(
            abi.encodeWithSignature("append(bytes32)", bytes32(uint256(7)))
        );
        require(!deposited && vault.INBOX().count() == 0, "pre-bind deposit accepted");

        (bool queued,) = address(vault.QUEUE()).call{value: 3}(
            abi.encodeWithSignature("enqueue(bytes)", hex"11")
        );
        require(!queued && vault.QUEUE().tail() == 0, "pre-bind forced item accepted");

        bytes memory bindEnvelope = hex"b1";
        V.Transition memory malformed = _normal(bindEnvelope, bytes32(uint256(0xb1)));
        V.Transition[] memory one = new V.Transition[](1);
        bytes[] memory oneEnvelope = new bytes[](1);
        one[0] = malformed;
        oneEnvelope[0] = bindEnvelope;
        require(!_attempt(one, oneEnvelope, bytes("")), "ordinary unbound transition accepted");

        V.Transition[] memory two = new V.Transition[](2);
        bytes[] memory twoEnvelopes = new bytes[](2);
        two[0] = _bind(bindEnvelope);
        two[1] = malformed;
        twoEnvelopes[0] = bindEnvelope;
        twoEnvelopes[1] = bindEnvelope;
        require(!_attempt(two, twoEnvelopes, bytes("")), "two-child bootstrap accepted");

        V.Transition memory bound = _initialize();
        require(
            vault.initialized() && vault.admissionOpen() && vault.acceptedHeight() == 1
                && vault.acceptedHead() == V.digest(bound),
            "bind did not initialize"
        );

        // A normal aggregate may have one child.  A two-child proving fixture
        // is useful qualification evidence, but it is not an L1 invariant.
        bytes memory envelope = hex"c1";
        V.Transition memory normal = _normal(envelope, bytes32(uint256(0xc1)));
        one[0] = normal;
        oneEnvelope[0] = envelope;
        _submit(one, oneEnvelope);
        require(vault.acceptedHeight() == 2 && vault.acceptedHead() == V.digest(normal), "normal singleton rejected");
    }

    /// #290 L1 controls: a failed or malformed bind leaves every vault, queue
    /// and inbox field unchanged, and a competing bind built for the pre-init
    /// state is stale once one bind is accepted.  Rebinding a bound cursor is
    /// rejected by the guest (`E_ALREADY_BOUND`), not by this L1 shape check.
    /// The verifier is a mock: admission/rollback controls only.
    function testBindRejectionsRollBackAndCompetingBindIsStale() public {
        bytes memory envelope = hex"b1";
        V.Transition memory valid = _bind(envelope);
        bytes32 validDigest = V.digest(valid);
        // Built independently against the same pre-init state; memory struct
        // assignment would alias `valid`.
        V.Transition memory competing = _bind(envelope);
        competing.postRoot = bytes32(uint256(0xc0));
        V.Transition[] memory one = new V.Transition[](1);
        bytes[] memory oneEnvelope = new bytes[](1);
        oneEnvelope[0] = envelope;

        V.Transition[8] memory bad;
        for (uint256 index; index < bad.length; ++index) {
            bad[index] = _bind(envelope);
        }
        bad[0].postVersion = bad[0].preVersion + 2;
        bad[1].postRoot = vault.genesisRoot();
        // Composer-valid (kept <= input, post = pre + kept): only the
        // bind-only count rule rejects it.
        bad[2].inputCount = 2;
        bad[3].outboxCount = 1;
        bad[3].outboxRoot = bytes32(uint256(1));
        bad[4].newBoundary.supply = 1;
        bad[5].height = 2;
        bad[6].instance = bytes32(uint256(0xbad));
        bad[7].daCommitment = bytes32(uint256(0xda));
        for (uint256 index; index < bad.length; ++index) {
            one[0] = bad[index];
            require(!_attempt(one, oneEnvelope, bytes("")), "malformed bind accepted");
            _requireUninitialized();
        }

        one[0] = valid;
        require(!_attempt(one, oneEnvelope, hex"01"), "bind with failing proof accepted");
        _requireUninitialized();

        _submit(one, oneEnvelope);
        require(vault.initialized() && vault.acceptedHeight() == 1, "valid bind rejected");

        // A competitor that also targeted the genesis predecessor is stale.
        require(!_attempt(one, oneEnvelope, bytes("")), "identical bind replay accepted");
        one[0] = competing;
        require(!_attempt(one, oneEnvelope, bytes("")), "competing stale bind accepted");

        require(vault.acceptedHeight() == 1 && vault.acceptedHead() == validDigest, "bound head changed");
    }

    /// Each case is valid for the composer, so only `_validateBindOnly`
    /// can reject it: the count rule, then the zero-boundary rule.
    function testBindOnlyCountsAndBoundaryAreEnforcedByL1() public {
        bytes memory envelope = hex"b1";
        V.Transition[] memory one = new V.Transition[](1);
        bytes[] memory oneEnvelope = new bytes[](1);
        oneEnvelope[0] = envelope;

        one[0] = _bind(envelope);
        one[0].inputCount = 2;
        require(!_attempt(one, oneEnvelope, bytes("")), "bind with input 2 kept 1 accepted");
        _requireUninitialized();

        one[0] = _bind(envelope);
        one[0].newBoundary.escrowDeposited = 1;
        one[0].newBoundary.feeAccountTransferred = 1;
        require(!_attempt(one, oneEnvelope, bytes("")), "bind with nonzero escrow boundary accepted");
        _requireUninitialized();
    }

    function _requireUninitialized() private view {
        (uint64 count,,,,,,,,) = vault.acceptedBoundary();
        require(
            !vault.initialized() && !vault.admissionOpen() && vault.acceptedHeight() == 0
                && vault.acceptedHead() == bytes32(0) && vault.acceptedRoot() == vault.genesisRoot()
                && vault.acceptedVersion() == vault.genesisVersion() && vault.lastAnchor() == 0 && count == 0
                && vault.QUEUE().cursor() == 0 && vault.QUEUE().tail() == 0 && vault.INBOX().count() == 0
                && vault.QUEUE().feeCredit(SUBMITTER) == 0,
            "failed bind mutated vault state"
        );
    }

    function testCanonicalAggregateValuesAndPerHeightOutboxes() public {
        _initialize();

        bytes memory firstEnvelope = hex"a1";
        bytes memory secondEnvelope = hex"b2";
        V.Transition memory first = _normal(firstEnvelope, bytes32(uint256(0xa1)));
        first.outboxCount = 1;
        first.outboxRoot = bytes32(uint256(0xaaa1));
        V.Transition memory second = _after(first, secondEnvelope, bytes32(uint256(0xb2)));
        second.outboxCount = 2;
        second.outboxRoot = bytes32(uint256(0xbbb2));

        V.Transition[] memory children = new V.Transition[](2);
        bytes[] memory envelopes = new bytes[](2);
        children[0] = first;
        children[1] = second;
        envelopes[0] = firstEnvelope;
        envelopes[1] = secondEnvelope;
        A.AggregateTransition memory aggregate = A.compose(_childKey(), children);
        verifier.expect(sha256(A.encode(aggregate)));

        _submit(children, envelopes);
        require(
            vault.acceptedHeight() == 3 && vault.acceptedHead() == V.digest(second)
                && vault.acceptedRoot() == second.postRoot,
            "aggregate endpoints wrong"
        );
        require(
            vault.outboxCount(2) == first.outboxCount && vault.outboxRoot(2) == first.outboxRoot
                && vault.outboxCount(3) == second.outboxCount && vault.outboxRoot(3) == second.outboxRoot,
            "intermediate outboxes lost"
        );
    }

    function testEnvelopeBindingRejectsSubstitutionMissingAndReordering() public {
        _initialize();

        bytes memory firstEnvelope = hex"a1";
        bytes memory secondEnvelope = hex"b2";
        V.Transition memory first = _normal(firstEnvelope, bytes32(uint256(0xa1)));
        V.Transition memory second = _after(first, secondEnvelope, bytes32(uint256(0xb2)));
        V.Transition[] memory children = new V.Transition[](2);
        bytes[] memory envelopes = new bytes[](2);
        children[0] = first;
        children[1] = second;
        envelopes[0] = hex"cc";
        envelopes[1] = secondEnvelope;
        require(!_attempt(children, envelopes, bytes("")), "substituted envelope accepted");

        bytes[] memory missing = new bytes[](1);
        missing[0] = firstEnvelope;
        require(!_attempt(children, missing, bytes("")), "missing envelope accepted");

        envelopes[0] = secondEnvelope;
        envelopes[1] = firstEnvelope;
        require(!_attempt(children, envelopes, bytes("")), "reordered envelopes accepted");
        require(vault.acceptedHeight() == 1, "failed envelope changed head");

        envelopes[0] = firstEnvelope;
        envelopes[1] = secondEnvelope;
        _submit(children, envelopes);
        require(vault.acceptedHeight() == 3, "valid envelopes did not recover");
    }

    function testInteriorForcedCheckpointAndVerifierFailureRollBack() public {
        _initialize();
        vault.QUEUE().enqueue{value: 3}(hex"11");
        vault.QUEUE().enqueue{value: 3}(hex"22");
        VM.roll(102);

        bytes memory firstEnvelope = hex"a1";
        bytes memory secondEnvelope = hex"b2";
        V.Transition memory first = _normal(firstEnvelope, bytes32(uint256(0xa1)));
        first.forcedTo = 1;
        (first.forcedAccTo,,,) = vault.QUEUE().checkpoints(1);
        V.Transition memory second = _after(first, secondEnvelope, bytes32(uint256(0xb2)));
        second.forcedTo = 2;
        (second.forcedAccTo,,,) = vault.QUEUE().checkpoints(2);

        V.Transition[] memory children = new V.Transition[](2);
        bytes[] memory envelopes = new bytes[](2);
        children[0] = first;
        children[1] = second;
        envelopes[0] = firstEnvelope;
        envelopes[1] = secondEnvelope;

        children[0].forcedAccTo = bytes32(uint256(0xdead));
        require(!_attempt(children, envelopes, bytes("")), "bad interior checkpoint accepted");
        require(
            vault.acceptedHeight() == 1 && vault.QUEUE().cursor() == 0 && vault.QUEUE().feeCredit(SUBMITTER) == 0,
            "checkpoint failure mutated state"
        );

        // Build a fresh contiguous pair after the rejected calldata.  Solidity
        // memory structs with nested boundaries can alias across copies.
        first = _normal(firstEnvelope, bytes32(uint256(0xa1)));
        first.forcedTo = 1;
        (first.forcedAccTo,,,) = vault.QUEUE().checkpoints(1);
        second = _after(first, secondEnvelope, bytes32(uint256(0xb2)));
        second.forcedTo = 2;
        (second.forcedAccTo,,,) = vault.QUEUE().checkpoints(2);
        children[0] = first;
        children[1] = second;
        require(!_attempt(children, envelopes, hex"01"), "failed verifier accepted");
        require(
            vault.acceptedHeight() == 1 && vault.QUEUE().cursor() == 0 && vault.QUEUE().feeCredit(SUBMITTER) == 0,
            "failed proof consumed queue"
        );

        first = _normal(firstEnvelope, bytes32(uint256(0xa1)));
        first.forcedTo = 1;
        (first.forcedAccTo,,,) = vault.QUEUE().checkpoints(1);
        second = _after(first, secondEnvelope, bytes32(uint256(0xb2)));
        second.forcedTo = 2;
        (second.forcedAccTo,,,) = vault.QUEUE().checkpoints(2);
        children[0] = first;
        children[1] = second;
        _submit(children, envelopes);
        require(
            vault.acceptedHeight() == 3 && vault.QUEUE().cursor() == 2 && vault.QUEUE().feeCredit(SUBMITTER) == 6,
            "forced range was not atomically consumed once"
        );
        require(!_attempt(children, envelopes, bytes("")), "aggregate replay accepted");
        require(vault.QUEUE().feeCredit(SUBMITTER) == 6, "replay re-credited forced reservations");
    }

    function testInteriorDepositPrefixMismatchRollsBack() public {
        _initialize();
        _appendDeposit(address(0x111), 10);
        VM.roll(103);

        bytes memory firstEnvelope = hex"a1";
        bytes memory secondEnvelope = hex"b2";
        V.Transition memory first = _normal(firstEnvelope, bytes32(uint256(0xa1)));
        (bytes32 digest, uint128 total) = vault.INBOX().prefix(1);
        first.newBoundary.depositsCount = 1;
        first.newBoundary.depositsDigest = digest;
        first.newBoundary.depositsCumulative = total;
        first.newBoundary.supply = total;
        V.Transition memory second = _after(first, secondEnvelope, bytes32(uint256(0xb2)));
        V.Transition memory invalidSecond = second;
        invalidSecond.newBoundary.depositsDigest = bytes32(uint256(0xdead));

        V.Transition[] memory children = new V.Transition[](2);
        bytes[] memory envelopes = new bytes[](2);
        children[0] = first;
        children[1] = invalidSecond;
        envelopes[0] = firstEnvelope;
        envelopes[1] = secondEnvelope;
        require(!_attempt(children, envelopes, bytes("")), "bad interior deposit prefix accepted");
        require(vault.acceptedHeight() == 1, "failed interior prefix advanced head");

        // Rebuild both children after the negative mutation to keep the
        // second predecessor tied to the exact first-child digest.
        first = _normal(firstEnvelope, bytes32(uint256(0xa1)));
        first.newBoundary.depositsCount = 1;
        first.newBoundary.depositsDigest = digest;
        first.newBoundary.depositsCumulative = total;
        first.newBoundary.supply = total;
        second = _after(first, secondEnvelope, bytes32(uint256(0xb2)));
        children[0] = first;
        children[1] = second;
        _submit(children, envelopes);
        (uint64 consumed,, uint128 consumedRao, uint128 supply,,,,,) = vault.acceptedBoundary();
        require(
            vault.acceptedHeight() == 3 && consumed == 1 && consumedRao == 10 && supply == 10,
            "valid deposit prefix did not advance"
        );
    }

    function testReplayHeightAndPredecessorFailures() public {
        _initialize();

        bytes memory envelope = hex"a1";
        V.Transition memory child = _normal(envelope, bytes32(uint256(0xa1)));
        V.Transition[] memory children = new V.Transition[](1);
        bytes[] memory envelopes = new bytes[](1);
        envelopes[0] = envelope;

        V.Transition memory wrongPredecessor = child;
        wrongPredecessor.predecessor = bytes32(0);
        children[0] = wrongPredecessor;
        require(!_attempt(children, envelopes, bytes("")), "wrong predecessor accepted");

        V.Transition memory wrongHeight = child;
        wrongHeight.height += 1;
        children[0] = wrongHeight;
        require(!_attempt(children, envelopes, bytes("")), "wrong height accepted");

        child = _normal(envelope, bytes32(uint256(0xa1)));
        children[0] = child;
        _submit(children, envelopes);
        require(vault.acceptedHeight() == 2, "normal transition missing");
        require(!_attempt(children, envelopes, bytes("")), "replay accepted");
    }

    function testClaimEscapeRejectsReentrancyInMockPlumbing() public {
        _initialize();
        _appendDeposit(address(0x111), 10);
        VM.roll(103);

        bytes memory envelope = hex"d1";
        V.Transition memory consumeDeposit = _normal(envelope, bytes32(uint256(0xd1)));
        (bytes32 digest, uint128 total) = vault.INBOX().prefix(1);
        consumeDeposit.newBoundary.depositsCount = 1;
        consumeDeposit.newBoundary.depositsDigest = digest;
        consumeDeposit.newBoundary.depositsCumulative = total;
        consumeDeposit.newBoundary.supply = total;
        V.Transition[] memory children = new V.Transition[](1);
        bytes[] memory envelopes = new bytes[](1);
        children[0] = consumeDeposit;
        envelopes[0] = envelope;
        _submit(children, envelopes);

        vault.QUEUE().enqueue{value: 3}(hex"11");
        VM.roll(block.number + vault.EXPIRY_WINDOW() + 1);
        vault.triggerEscape();
        require(vault.escaped() && vault.frozenSupply() == 10, "escape did not freeze accepted boundary");

        VM.etch(address(0x800), address(new AggregateReentrantTransferMock()).code);
        bytes32 firstAccount = bytes32(uint256(1));
        bytes32 secondAccount = bytes32(uint256(2));
        vault.claimEscape(firstAccount, abi.encode(firstAccount, uint64(4)));
        require(
            vault.escapedAccount(firstAccount) && !vault.escapedAccount(secondAccount) && vault.paidEscapes() == 4
                && address(0x555).balance == 4e9,
            "claim reentrancy guard failed"
        );
    }

    function testConcreteJmtVaultPinsDeployedResolverAndProfile() public {
        uint32[8] memory childVk;
        childVk[0] = 1;
        address predictedVault = VM.computeCreateAddress(address(this), VM.getNonce(address(this)));
        AggregateNativeJmtVaultV3 concrete = new AggregateNativeJmtVaultV3{value: 1e9}(
            _queueConfig(),
            2,
            100,
            1,
            1000,
            bytes32(uint256(1)),
            0,
            bytes32(uint256(2)),
            POLICY,
            address(verifier),
            address(verifier).codehash,
            bytes32(uint256(4)),
            childVk,
            address(composer),
            address(composer).codehash,
            2,
            1
        );
        _checkPrebindPlan(concrete, predictedVault, bytes32(uint256(4)), bytes32(uint256(1)));
        bytes32 expectedProfile = TaoExitProfileV3.profileHash(
            bytes32(uint256(1)), 0, bytes32(uint256(2)), concrete.exitPolicyHash()
        );
        require(
            !concrete.initialized() && !concrete.admissionOpen() && address(concrete.EXIT_RESOLVER()).code.length != 0
                && address(concrete.EXIT_RESOLVER()).codehash == concrete.exitResolverCodehash()
                && concrete.escapeProfileHash() == expectedProfile
                && concrete.EXIT_RESOLVER().profileHash() == expectedProfile,
            "concrete resolver/profile not pinned"
        );
        require(address(concrete).code.length <= 24576, "vault exceeds EIP-170");
        require(address(composer).code.length <= 24576, "composer exceeds EIP-170");
        bytes memory constructorArgs = abi.encode(
            _queueConfig(), uint256(2), uint256(100), uint256(1), uint256(1000),
            bytes32(uint256(1)), uint64(0), bytes32(uint256(2)), POLICY,
            address(verifier), address(verifier).codehash, bytes32(uint256(4)), childVk,
            address(composer), address(composer).codehash, uint64(2), uint64(1)
        );
        require(type(AggregateNativeJmtVaultV3).creationCode.length + constructorArgs.length <= 49152,
            "vault exceeds EIP-3860");
    }

    function _checkPrebindPlan(AggregateNativeJmtVaultV3 concrete, address predictedVault, bytes32 vkey, bytes32 root)
        private
        view
    {
        address queue = VM.computeCreateAddress(predictedVault, 1);
        address inbox = VM.computeCreateAddress(predictedVault, 2);
        require(address(concrete) == predictedVault, "vault CREATE address");
        require(address(concrete.QUEUE()) == queue && address(concrete.INBOX()) == inbox, "vault child CREATE order");
        require(
            concrete.instance()
                == keccak256(
                    abi.encode(keccak256("ranvier/v3-instance/v1"), block.chainid, predictedVault, vkey, root)
                ),
            "planned bind instance"
        );
        (bytes32 initial,,,) = concrete.QUEUE().checkpoints(0);
        require(
            initial == keccak256(abi.encode("ranvier/forced-queue/v3", block.chainid, queue)), "queue checkpoint zero"
        );
    }

    function testForcedQueueRejectsOneByteAboveProfileCap() public {
        _initialize();
        uint256 cap = vault.QUEUE().MAX_TX_BYTES();
        bytes memory oversized = new bytes(cap + 1);
        uint256 fee = vault.QUEUE().MAX_TX_WORK() + vault.QUEUE().WORK_OVERHEAD()
            + oversized.length * vault.QUEUE().WORK_PER_BYTE();
        (bool accepted,) = address(vault.QUEUE()).call{value: fee}(
            abi.encodeWithSignature("enqueue(bytes)", oversized)
        );
        require(!accepted && vault.QUEUE().tail() == 0, "oversized forced item enqueued");
        bytes memory maximum = new bytes(cap);
        fee = vault.QUEUE().MAX_TX_WORK() + vault.QUEUE().WORK_OVERHEAD()
            + maximum.length * vault.QUEUE().WORK_PER_BYTE();
        vault.QUEUE().enqueue{value: fee}(maximum);
        require(vault.QUEUE().tail() == 1, "maximum-sized forced item rejected");
    }

    /// Outbox claims from two per-height outboxes accepted in one aggregate.
    /// Mock precompiles only: this checks L1 claim accounting, not a native
    /// payout on Subtensor.
    function testAggregateOutboxClaimsPerHeightReplayRollbackAndEscape() public {
        _initialize();
        _appendDeposit(address(0x111), 10);
        VM.roll(103);

        bytes memory firstEnvelope = hex"a1";
        bytes memory secondEnvelope = hex"b2";
        V.Transition memory first = _normal(firstEnvelope, bytes32(uint256(0xa1)));
        _consumeFirstDeposit(first);
        first.newBoundary.supply = 4;
        first.newBoundary.issuedWithdrawals = 6;
        S.Obligation[] memory heightTwo = new S.Obligation[](2);
        heightTwo[0] = S.Obligation(vault.instance(), 0, 2, 0, bytes32(uint256(9)), 0, 4, bytes32(uint256(0x777)));
        heightTwo[1] = S.Obligation(vault.instance(), 0, 2, 1, bytes32(uint256(10)), 0, 2, bytes32(uint256(0xaaa)));
        first.outboxCount = 2;
        first.outboxRoot = S.outboxRoot(heightTwo);

        V.Transition memory second = _after(first, secondEnvelope, bytes32(uint256(0xb2)));
        second.newBoundary = _copyBoundary(first.newBoundary);
        second.newBoundary.supply = 1;
        second.newBoundary.issuedWithdrawals = 9;
        // Index 0 reuses the height-2 index-0 intent at a different position.
        S.Obligation[] memory heightThree = new S.Obligation[](2);
        heightThree[0] = S.Obligation(vault.instance(), 0, 3, 0, bytes32(uint256(9)), 0, 2, bytes32(uint256(0x888)));
        heightThree[1] = S.Obligation(vault.instance(), 0, 3, 1, bytes32(uint256(11)), 0, 1, bytes32(uint256(0xbbb)));
        second.outboxCount = 2;
        second.outboxRoot = S.outboxRoot(heightThree);

        V.Transition[] memory children = new V.Transition[](2);
        bytes[] memory envelopes = new bytes[](2);
        children[0] = first;
        children[1] = second;
        envelopes[0] = firstEnvelope;
        envelopes[1] = secondEnvelope;
        _submit(children, envelopes);
        require(vault.acceptedHeight() == 3 && address(vault).balance == 11e9, "aggregate not accepted");

        S.Obligation memory leaf = heightTwo[0];
        bytes32[] memory proof = S.siblingsOf(heightTwo, 0);

        // `leaf` aliases `heightTwo[0]`; restore the literal beneficiary.
        leaf.beneficiary = bytes32(uint256(0x999));
        require(!_claim(leaf, proof), "wrong beneficiary accepted");
        leaf.beneficiary = bytes32(uint256(0x777));
        require(!_claim(leaf, S.siblingsOf(heightTwo, 1)), "wrong sibling path accepted");
        require(!_claim(leaf, S.siblingsOf(heightThree, 0)), "other height's path accepted");
        _requireUnclaimed(leaf);

        // ED_RESERVE + principal - paid after this claim is 1 + 10 - 4 = 7
        // rao.  One rao below that floor plus the payout must fail.
        VM.deal(address(vault), 10e9);
        require(!_claim(leaf, proof), "payout below ED reserve accepted");
        _requireUnclaimed(leaf);
        VM.deal(address(vault), 11e9);

        VM.etch(address(0x800), address(new AggregateRevertTransferMock()).code);
        require(!_claim(leaf, proof), "failed transfer accepted");
        _requireUnclaimed(leaf);
        VM.etch(address(0x800), address(new AggregateNoopTransferMock()).code);
        require(!_claim(leaf, proof), "transfer without balance delta accepted");
        _requireUnclaimed(leaf);
        VM.etch(address(0x800), address(new AggregateTransferMock()).code);

        vault.claimOutbox(leaf, proof);
        require(
            vault.spentPosition(2, 0) && vault.spentIntent(leaf.intent) && vault.paidWithdrawals() == 4
                && address(0x777).balance == 4e9 && address(vault).balance == 7e9,
            "height-2 withdrawal not paid"
        );
        require(!_claim(leaf, proof), "same position replay accepted");
        // Valid inclusion at an unspent position, within the issued cap and
        // the reserve floor: only the spent intent rejects it.
        require(!_claim(heightThree[0], S.siblingsOf(heightThree, 0)), "same intent at another height paid");
        require(!vault.spentPosition(3, 0) && vault.paidWithdrawals() == 4, "intent replay mutated state");

        vault.claimOutbox(heightThree[1], S.siblingsOf(heightThree, 1));
        require(
            vault.spentPosition(3, 1) && vault.paidWithdrawals() == 5 && address(0xbbb).balance == 1e9,
            "height-3 withdrawal not paid"
        );

        _escape();
        require(!_claim(leaf, proof), "replay accepted after escape");
        vault.claimOutbox(heightTwo[1], S.siblingsOf(heightTwo, 1));
        require(
            vault.spentPosition(2, 1) && vault.paidWithdrawals() == 7 && address(0xaaa).balance == 2e9
                && address(vault).balance == 4e9,
            "accepted intermediate height not claimable after escape"
        );
    }

    /// Test-only inconsistent guest output: each kind's leaves exceed the
    /// boundary's issued counter, so only the delivery caps can reject the
    /// excess.  Every rejected claim is within the reserve floor.
    function testAggregateOutboxWithdrawalAndIssuedRefundCaps() public {
        _initialize();
        _appendDeposit(address(0x111), 10);
        VM.roll(103);

        bytes memory envelope = hex"c1";
        V.Transition memory child = _normal(envelope, bytes32(uint256(0xc1)));
        _consumeFirstDeposit(child);
        child.newBoundary.supply = 3;
        child.newBoundary.issuedWithdrawals = 3;
        child.newBoundary.issuedDepositRefunds = 4;
        S.Obligation[] memory leaves = new S.Obligation[](4);
        leaves[0] = S.Obligation(vault.instance(), 0, 2, 0, bytes32(uint256(20)), 0, 3, bytes32(uint256(0x777)));
        leaves[1] = S.Obligation(vault.instance(), 0, 2, 1, bytes32(uint256(21)), 0, 1, bytes32(uint256(0x778)));
        leaves[2] = S.Obligation(vault.instance(), 0, 2, 2, bytes32(uint256(22)), 1, 4, bytes32(uint256(0x888)));
        leaves[3] = S.Obligation(vault.instance(), 0, 2, 3, bytes32(uint256(23)), 1, 1, bytes32(uint256(0x889)));
        child.outboxCount = 4;
        child.outboxRoot = S.outboxRoot(leaves);
        V.Transition[] memory children = new V.Transition[](1);
        bytes[] memory envelopes = new bytes[](1);
        children[0] = child;
        envelopes[0] = envelope;
        _submit(children, envelopes);

        vault.claimOutbox(leaves[0], S.siblingsOf(leaves, 0));
        require(vault.paidWithdrawals() == 3 && address(vault).balance == 8e9, "withdrawal not paid");
        require(!_claim(leaves[1], S.siblingsOf(leaves, 1)), "withdrawal above issued cap paid");
        _requireUnclaimed(leaves[1]);
        require(vault.paidWithdrawals() == 3, "withdrawal cap mutated state");

        vault.claimOutbox(leaves[2], S.siblingsOf(leaves, 2));
        require(
            vault.paidIssuedRefunds() == 4 && vault.paidWithdrawals() == 3 && address(0x888).balance == 4e9
                && address(vault).balance == 4e9,
            "issued refund not paid"
        );
        require(!_claim(leaves[3], S.siblingsOf(leaves, 3)), "refund above issued cap paid");
        _requireUnclaimed(leaves[3]);
        require(vault.paidIssuedRefunds() == 4, "refund cap mutated state");
    }

    /// Unconsumed published deposits are refundable only after escape and
    /// only in [consumed count, frozen tail).  Mock precompiles only.
    function testAggregateRefundUnconsumedAfterEscapeOnly() public {
        _initialize();
        _appendDeposit(address(0x111), 10);
        VM.roll(103);
        bytes memory envelope = hex"d1";
        V.Transition memory child = _normal(envelope, bytes32(uint256(0xd1)));
        _consumeFirstDeposit(child);
        child.newBoundary.supply = 10;
        V.Transition[] memory children = new V.Transition[](1);
        bytes[] memory envelopes = new bytes[](1);
        children[0] = child;
        envelopes[0] = envelope;
        _submit(children, envelopes);

        _appendDeposit(address(0x111), 4);
        _appendDeposit(address(0x222), 3);
        bytes32 receiver = bytes32(uint256(7));
        bytes32 refundOne = bytes32((uint256(1) << 200) | uint256(uint160(address(0x111))));
        bytes32 refundTwo = bytes32((uint256(1) << 200) | uint256(uint160(address(0x222))));

        require(!_refund(1, receiver, refundOne, 4), "refund accepted before escape");
        _escape();
        (uint64 consumed,,,,,,,,) = vault.acceptedBoundary();
        require(
            consumed == 1 && vault.frozenInboxTail() == 3 && address(vault).balance == 18e9,
            "escape did not freeze the inbox"
        );

        // Deposit 0 is authentic and the vault is solvent for it; only the
        // consumed-prefix bound rejects it.
        require(!_refund(0, receiver, refundOne, 10), "consumed deposit refunded");
        require(!vault.refundedDeposit(0), "consumed refund mutated state");
        require(!_refund(1, bytes32(uint256(8)), refundOne, 4), "wrong receiver accepted");
        require(!_refund(1, receiver, refundTwo, 4), "wrong refund account accepted");
        require(!_refund(1, receiver, refundOne, 3), "wrong amount accepted");
        // There is no prefix past the frozen tail (the inbox is closed), so
        // this also fails the inbox bounds; it documents the public bound.
        require(!_refund(3, receiver, refundOne, 4), "index at frozen tail accepted");
        _requireUnrefunded(1);

        // ED_RESERVE + principal - paid after this refund is 1 + 17 - 4 = 14.
        VM.deal(address(vault), 17e9);
        require(!_refund(1, receiver, refundOne, 4), "refund below ED reserve accepted");
        VM.deal(address(vault), 18e9);
        _requireUnrefunded(1);

        VM.etch(address(0x800), address(new AggregateRevertTransferMock()).code);
        require(!_refund(1, receiver, refundOne, 4), "failed refund transfer accepted");
        _requireUnrefunded(1);
        VM.etch(address(0x800), address(new AggregateNoopTransferMock()).code);
        require(!_refund(1, receiver, refundOne, 4), "refund without balance delta accepted");
        _requireUnrefunded(1);
        VM.etch(address(0x800), address(new AggregateTransferMock()).code);

        vault.refundUnconsumed(1, receiver, refundOne, 4);
        require(
            vault.refundedDeposit(1) && vault.paidUnconsumedRefunds() == 4 && address(0x111).balance == 4e9
                && address(vault).balance == 14e9,
            "unconsumed deposit not refunded"
        );
        require(!_refund(1, receiver, refundOne, 4), "double refund accepted");
        require(vault.paidUnconsumedRefunds() == 4 && address(0x111).balance == 4e9, "double refund mutated state");

        vault.refundUnconsumed(2, receiver, refundTwo, 3);
        require(
            vault.refundedDeposit(2) && vault.paidUnconsumedRefunds() == 7 && address(0x222).balance == 3e9
                && address(vault).balance == 11e9,
            "last unconsumed deposit not refunded"
        );
    }

    /// The refund amount must match both the authenticated deposit digest and
    /// the inbox's own prefix totals.  The inbox code is replaced by a
    /// test-only record whose digest is real but whose total disagrees; with
    /// the real code put back, the identical call succeeds.
    function testAggregateRefundRejectsInboxTotalDisagreeingWithDigest() public {
        _initialize();
        _appendDeposit(address(0x111), 10);
        VM.roll(103);
        bytes memory envelope = hex"d1";
        V.Transition memory child = _normal(envelope, bytes32(uint256(0xd1)));
        _consumeFirstDeposit(child);
        child.newBoundary.supply = 10;
        V.Transition[] memory children = new V.Transition[](1);
        bytes[] memory envelopes = new bytes[](1);
        children[0] = child;
        envelopes[0] = envelope;
        _submit(children, envelopes);
        _appendDeposit(address(0x111), 4);
        _appendDeposit(address(0x222), 3);
        _escape();

        bytes32 receiver = bytes32(uint256(7));
        bytes32 refundOne = bytes32((uint256(1) << 200) | uint256(uint160(address(0x111))));
        address inbox = address(vault.INBOX());
        bytes memory realInbox = inbox.code;
        VM.etch(inbox, address(new AggregateInconsistentInboxMock(inbox, 1, 3)).code);
        require(!_refund(1, receiver, refundOne, 4), "refund with inconsistent inbox total accepted");
        _requireUnrefunded(1);

        VM.etch(inbox, realInbox);
        vault.refundUnconsumed(1, receiver, refundOne, 4);
        require(vault.refundedDeposit(1) && address(0x111).balance == 4e9, "consistent refund rejected");
    }

    function _consumeFirstDeposit(V.Transition memory transition) private view {
        (bytes32 digest, uint128 total) = vault.INBOX().prefix(1);
        transition.newBoundary.depositsCount = 1;
        transition.newBoundary.depositsDigest = digest;
        transition.newBoundary.depositsCumulative = total;
    }

    function _copyBoundary(S.TaoBoundary memory boundary) private pure returns (S.TaoBoundary memory) {
        return abi.decode(abi.encode(boundary), (S.TaoBoundary));
    }

    function _escape() private {
        vault.QUEUE().enqueue{value: 3}(hex"11");
        VM.roll(block.number + vault.EXPIRY_WINDOW() + 1);
        vault.triggerEscape();
        require(vault.escaped(), "escape not triggered");
    }

    function _claim(S.Obligation memory leaf, bytes32[] memory siblings) private returns (bool ok) {
        (ok,) = address(vault).call(abi.encodeCall(vault.claimOutbox, (leaf, siblings)));
    }

    function _refund(uint64 index, bytes32 receiver, bytes32 refund, uint64 amount) private returns (bool ok) {
        (ok,) = address(vault).call(abi.encodeCall(vault.refundUnconsumed, (index, receiver, refund, amount)));
    }

    function _requireUnclaimed(S.Obligation memory leaf) private view {
        require(
            !vault.spentPosition(leaf.height, leaf.index) && !vault.spentIntent(leaf.intent)
                && address(uint160(uint256(leaf.beneficiary))).balance == 0,
            "rejected claim mutated state"
        );
    }

    function _requireUnrefunded(uint64 index) private view {
        require(
            !vault.refundedDeposit(index) && vault.paidUnconsumedRefunds() == 0 && address(vault).balance == 18e9,
            "rejected refund mutated state"
        );
    }

    function _initialize() private returns (V.Transition memory bound) {
        bytes memory envelope = hex"b1";
        bound = _bind(envelope);
        V.Transition[] memory children = new V.Transition[](1);
        bytes[] memory envelopes = new bytes[](1);
        children[0] = bound;
        envelopes[0] = envelope;
        _submit(children, envelopes);
    }

    function _bind(bytes memory envelope) private view returns (V.Transition memory transition) {
        transition = _normal(envelope, bytes32(uint256(0xb1)));
        transition.inputCount = 1;
        transition.keptCount = 1;
        transition.postVersion = transition.preVersion + 1;
    }

    function _normal(bytes memory envelope, bytes32 postRoot) private view returns (V.Transition memory transition) {
        transition.chainId = block.chainid;
        transition.vault = address(vault);
        transition.queue = address(vault.QUEUE());
        transition.instance = vault.instance();
        transition.executionSpecDigest = vault.executionSpecHash();
        transition.predecessor = vault.acceptedHead();
        transition.height = vault.acceptedHeight() + 1;
        transition.epoch = vault.acceptedEpoch();
        transition.preRoot = vault.acceptedRoot();
        transition.preVersion = vault.acceptedVersion();
        transition.postRoot = postRoot;
        transition.postVersion = transition.preVersion;
        transition.daCommitment = _da(envelope);
        transition.anchorBlock = block.number - 1;
        transition.forcedFrom = vault.QUEUE().cursor();
        transition.forcedTo = transition.forcedFrom;
        (transition.forcedAccTo,,,) = vault.QUEUE().checkpoints(transition.forcedTo);
        transition.alphaEffects = vault.ALPHA_EMPTY();
    }

    function _after(V.Transition memory prior, bytes memory envelope, bytes32 postRoot)
        private
        view
        returns (V.Transition memory transition)
    {
        transition = _normal(envelope, postRoot);
        transition.predecessor = V.digest(prior);
        transition.height = prior.height + 1;
        transition.epoch = prior.epoch;
        transition.preRoot = prior.postRoot;
        transition.preVersion = prior.postVersion;
        transition.postVersion = prior.postVersion;
        transition.oldBoundary = prior.newBoundary;
        transition.newBoundary = prior.newBoundary;
        transition.forcedFrom = prior.forcedTo;
        transition.forcedTo = prior.forcedTo;
        (transition.forcedAccTo,,,) = vault.QUEUE().checkpoints(transition.forcedTo);
    }

    function _appendDeposit(address depositor, uint64 rao) private {
        // Resolve the inbox before the prank so the depositor makes the append.
        address inbox = address(vault.INBOX());
        VM.deal(depositor, uint256(rao) * 1e9);
        VM.prank(depositor);
        (bool ok,) = inbox.call{value: uint256(rao) * 1e9}(
            abi.encodeWithSignature("append(bytes32)", bytes32(uint256(7)))
        );
        require(ok, "deposit append failed");
    }

    function _submit(V.Transition[] memory children, bytes[] memory envelopes) private {
        VM.prank(SUBMITTER, SUBMITTER);
        vault.submitAggregateV3(children, envelopes, bytes(""));
    }

    function _attempt(V.Transition[] memory children, bytes[] memory envelopes, bytes memory proof)
        private
        returns (bool ok)
    {
        VM.prank(SUBMITTER, SUBMITTER);
        (ok,) = address(vault).call(
            abi.encodeWithSelector(vault.submitAggregateV3.selector, children, envelopes, proof)
        );
    }

    function _childKey() private view returns (uint32[8] memory childVk) {
        childVk = vault.childVkWords();
    }

    function _queueConfig() private pure returns (AggregateAdmissionV3.QueueConfig memory config) {
        config = AggregateAdmissionV3.QueueConfig(1, 1, 1, 1, 100, 100, 10, 100, 100, 1, 16);
    }

    function _da(bytes memory envelope) private pure returns (bytes32) {
        return keccak256(abi.encodePacked("ranvier/da-envelope/v1", bytes1(0), uint64(envelope.length), envelope));
    }
}
