// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;
import {NativeAtomicVaultV3} from "../src/NativeAtomicVaultV3.sol";
import {AtomicAdmissionV3} from "../src/AtomicAdmissionV3.sol";
import {V3Transition as V} from "tao-proof/src/V3Transition.sol";
import {DAEnvelopeCommitment as DA} from "../src/DAEnvelopeCommitment.sol";
import {TaoProofStatement as S} from "tao-proof/src/TaoProofStatement.sol";
interface Vm { function roll(uint256) external; function chainId(uint256) external; function prank(address,address) external; function prank(address) external; function expectRevert(bytes4) external; function etch(address,bytes calldata) external; function deal(address,uint256) external; }
// Test controls do not establish target-runtime precompile behavior.
contract MappingMock { function addressMapping(address a) external pure returns (bytes32) { return a == address(0x333) ? bytes32(0) : bytes32((uint256(1) << 200) | uint256(uint160(a))); } }
contract BrokenBalanceMock { function getFreeBalance(bytes32) external pure returns (uint256) { return 7; } }
contract ForceEther { constructor() payable {} function sendTo(address payable target) external { selfdestruct(target); } }
contract FeeReceiver {
    address immutable queue;
    bool public reject = true;
    bool public reentered;
    constructor(address q) { queue = q; }
    function enqueue() external payable { (bool ok,) = queue.call{value: msg.value}(abi.encodeWithSignature("enqueue(bytes)", hex"55")); require(ok); }
    function setAccept() external { reject = false; }
    function withdraw() external { (bool ok,) = queue.call(abi.encodeWithSignature("withdrawFeeCredit()")); require(ok); }
    receive() external payable {
        if (reject) revert();
        (bool ok,) = queue.call(abi.encodeWithSignature("withdrawFeeCredit()"));
        reentered = ok;
    }
}
contract BalanceMock { function getFreeBalance(bytes32 a) external view returns (uint256) { return address(uint160(uint256(a))).balance / 1e9; } }
// Test-only resolver, never a production balance proof.
contract TestVault is NativeAtomicVaultV3 {
    constructor(QueueConfig memory c, address verifier)
        payable NativeAtomicVaultV3(c, 2, 100, 1, 1000, bytes32(uint256(1)), 0,
            bytes32(uint256(2)), hex"000001020304050800000000000000004001000000000000100000000000000001000000000000", verifier, verifier.codehash,
            bytes32(uint256(4)), 2, 1) {}
    function _resolveExit(bytes32 root, uint64 version, bytes32 account, bytes calldata witness) internal pure override returns (bytes32, uint64) {
        require(root == bytes32(uint256(2)) && version == 1, "wrong root or version");
        require(keccak256(witness) == keccak256(abi.encode(account, uint64(4))), "invalid proof");
        return (bytes32(uint256(uint160(address(0x555)))), 4);
    }
}
// Simulates transfer behavior solely for local accounting tests.
contract TransferMock {
    function transferKeepAlive(bytes32 recipient, uint256 amount) external {
        Vm v = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
        address target = address(uint160(uint256(recipient)));
        v.deal(msg.sender, msg.sender.balance - amount * 1e9);
        v.deal(target, target.balance + amount * 1e9);
    }
}
contract RevertTransferMock { function transferKeepAlive(bytes32, uint256) external pure { revert("transfer"); } }
contract NoopTransferMock { function transferKeepAlive(bytes32, uint256) external pure {} }
contract ReentrantTransferMock {
    function transferKeepAlive(bytes32 recipient, uint256 amount) external {
        bytes32 second = bytes32(uint256(2));
        (bool ok,) = msg.sender.call(abi.encodeWithSignature("claimEscape(bytes32,bytes)", second, abi.encode(second, uint64(4))));
        require(!ok, "reentrant claim accepted");
        Vm v = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
        address target = address(uint160(uint256(recipient)));
        v.deal(msg.sender, msg.sender.balance - amount * 1e9);
        v.deal(target, target.balance + amount * 1e9);
    }
}
contract TestVerifier {
    bytes32 expectedHash;
    bool strict;
    function expect(bytes32 h) external { expectedHash = h; strict = true; }
    function verifyProof(bytes32 key, bytes calldata values, bytes calldata proof) external view {
        require(proof.length == 0 && key == bytes32(uint256(4)), "proof");
        if (strict) require(sha256(values) == expectedHash, "public values");
    }
}
contract NativeAtomicVaultV3Test {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    NativeAtomicVaultV3 vault;
    receive() external payable {}
    function setUp() public {
        vm.chainId(42); vm.roll(100);
        vm.etch(address(0x80c), address(new MappingMock()).code);
        vm.etch(address(0x80e), address(new BalanceMock()).code);
        TestVerifier verifier = new TestVerifier();
        AtomicAdmissionV3.QueueConfig memory c = AtomicAdmissionV3.QueueConfig(1,1,1,1,100,100,10,100,100,1,16);
        vm.etch(address(0x800), address(new TransferMock()).code);
        vm.deal(address(this), 1e9);
        vault = new TestVault{value: 1e9}(c, address(verifier));
    }
    function transition(bytes memory envelope) private view returns (V.Transition memory t) {
        t.chainId = block.chainid; t.vault = address(vault); t.queue = address(vault.QUEUE());
        t.instance = vault.instance(); t.executionSpecDigest = vault.executionSpecHash();
        t.alphaEffects = vault.ALPHA_EMPTY();
        t.predecessor = vault.acceptedHead(); t.height = vault.acceptedHeight()+1;
        t.preRoot = vault.acceptedRoot(); t.postRoot = bytes32(uint256(2));
        t.preVersion = vault.acceptedVersion(); t.postVersion = t.preVersion;
        t.anchorBlock = block.number-1; (t.forcedAccTo,,,) = vault.QUEUE().checkpoints(0);
        t.daCommitment = keccak256(abi.encodePacked("ranvier/da-envelope/v1", bytes1(0), uint64(envelope.length), envelope));
    }
    function testAcceptThenReplayAndBadProof() public {
        bytes memory e = hex"01"; V.Transition memory t = transition(e);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        require(vault.acceptedHeight() == 1 && vault.acceptedRoot() == t.postRoot);
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        t = transition(e); t.postRoot = bytes32(uint256(3));
        vm.prank(address(123),address(123)); (bool ok,) = address(vault).call(abi.encodeCall(vault.submitV3,(t,e,hex"01")));
        require(!ok && vault.acceptedHeight() == 1 && vault.acceptedRoot() == bytes32(uint256(2)));
    }
    function testVerifierReceivesExactCanonicalValues() public {
        bytes memory e = hex"01"; V.Transition memory t = transition(e);
        TestVerifier verifier = TestVerifier(address(vault.verifier()));
        verifier.expect(sha256(V.encode(t)));
        // gasUsedTotal is not otherwise checked by L1; only the strict mock
        // catches a proof over the wrong public-values bytes.
        t.gasUsedTotal = 8;
        vm.prank(address(123),address(123));
        (bool ok,) = address(vault).call(abi.encodeCall(vault.submitV3,(t,e,bytes(""))));
        require(!ok && vault.acceptedHeight() == 0);
        t.gasUsedTotal = 0;
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        require(vault.acceptedHead() == sha256(V.encode(t)));
    }
    function testDepositPrefixAndConservation() public {
        address driver = 0xf24FF3a9CF04c71Dbc94D0b566f7A27B94566cac;
        vm.deal(driver, 10e9);
        address inbox = address(vault.INBOX());
        vm.prank(driver);
        (bool sent,) = inbox.call{value: 10e9}(abi.encodeWithSignature("append(bytes32)", bytes32(uint256(7))));
        require(sent);
        vm.roll(102);
        bytes memory e = hex"01"; V.Transition memory t = transition(e);
        (bytes32 digest, uint128 amount) = vault.INBOX().prefix(1);
        t.newBoundary.depositsCount = 1; t.newBoundary.depositsDigest = digest;
        t.newBoundary.depositsCumulative = amount; t.newBoundary.supply = amount;
        // Deposit at block 100 is not mature at anchor 101.
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        vm.roll(103); t.anchorBlock = 102;
        t.newBoundary.supply++;
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        t.newBoundary.supply--;
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        (uint64 count,,uint128 total,uint128 supply,,,,,) = vault.acceptedBoundary();
        require(count == 1 && total == 10 && supply == 10);
    }
    function depositMany(uint256 count) private {
        address depositor = address(0x111); address inbox = address(vault.INBOX());
        vm.deal(depositor, count * 2e9);
        for (uint256 i; i < count; ++i) {
            vm.prank(depositor);
            (bool ok,) = inbox.call{value: 2e9}(abi.encodeWithSignature("append(bytes32)", bytes32(uint256(7))));
            require(ok);
        }
    }
    function setDepositBoundary(V.Transition memory t, uint64 n) private view {
        (t.newBoundary.depositsDigest, t.newBoundary.depositsCumulative) = vault.INBOX().prefix(n);
        t.newBoundary.depositsCount = n;
        t.newBoundary.supply = t.newBoundary.depositsCumulative;
    }
    function testTwoMatureDeposits() public {
        depositMany(2); vm.roll(103); bytes memory e = hex"01";
        V.Transition memory t = transition(e); setDepositBoundary(t, 2);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        (uint64 count,,uint128 total,,,,,,) = vault.acceptedBoundary();
        require(count == 2 && total == 4);
    }
    function testDepositCapAndIncompletePrefix() public {
        depositMany(5); vm.roll(103); bytes memory e = hex"01";
        V.Transition memory t = transition(e); setDepositBoundary(t, 5);
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        setDepositBoundary(t, 3);
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        setDepositBoundary(t, 4); t.newBoundary.depositsDigest = bytes32(uint256(1));
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        require(vault.acceptedHeight() == 0 && vault.QUEUE().cursor() == 0);
        setDepositBoundary(t, 4);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        (uint64 count,,uint128 total,,,,,,) = vault.acceptedBoundary();
        require(count == 4 && total == 8 && vault.INBOX().count() == 5);
        V.Transition memory next = transition(e);
        next.oldBoundary = abi.decode(abi.encode(t.newBoundary), (S.TaoBoundary));
        next.newBoundary = abi.decode(abi.encode(t.newBoundary), (S.TaoBoundary));
        setDepositBoundary(next, 5);
        vm.prank(address(123),address(123)); vault.submitV3(next,e,"");
        (count,,total,,,,,,) = vault.acceptedBoundary();
        require(count == 5 && total == 10);
    }
    function testImmatureTailAfterNonzeroCursor() public {
        depositMany(2); vm.roll(103); bytes memory e = hex"01";
        V.Transition memory t = transition(e); setDepositBoundary(t, 2);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        depositMany(1); // block 103; enqueued by anchor 104 but not mature.
        vm.roll(105);
        V.Transition memory next = transition(e);
        next.oldBoundary = abi.decode(abi.encode(t.newBoundary), (S.TaoBoundary));
        next.newBoundary = abi.decode(abi.encode(t.newBoundary), (S.TaoBoundary));
        next.postRoot = bytes32(uint256(3)); next.anchorBlock = 104; setDepositBoundary(next, 3);
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(next,e,"");
        require(vault.acceptedHeight() == 1);
        vm.roll(106); next.anchorBlock = 105;
        vm.prank(address(123),address(123)); vault.submitV3(next,e,"");
        (uint64 count,,uint128 total,,,,,,) = vault.acceptedBoundary();
        require(count == 3 && total == 6);
    }
    function testForcedAccumulatorMismatchRollsBack() public {
        vm.deal(address(this), 3); vault.QUEUE().enqueue{value: 3}(hex"11");
        vm.roll(102); bytes memory e = hex"01"; V.Transition memory t = transition(e);
        t.forcedTo = 1; (bytes32 correct,,,uint256 deadline) = vault.QUEUE().checkpoints(1);
        // Correct item with a deliberately wrong start checkpoint; unlike a
        // guest proof, this test-only hash does not establish real execution.
        t.forcedAccTo = keccak256(abi.encode(bytes32(uint256(1)), uint256(0), address(this), keccak256(hex"11"), deadline));
        require(t.forcedAccTo != correct);
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        require(vault.acceptedHeight() == 0 && vault.QUEUE().cursor() == 0 && vault.QUEUE().feeCredit(address(123)) == 0);
        t.forcedAccTo = correct;
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        require(vault.acceptedHeight() == 1 && vault.QUEUE().cursor() == 1);
    }
    function testPermissionlessDepositsAndMinimum() public {
        address a = address(0x111); address b = address(0x222);
        address inbox = address(vault.INBOX()); bytes32 receiver = bytes32(uint256(7));
        vm.deal(a, 10e9); vm.deal(b, 10e9);
        vm.prank(a); (bool tooSmall,) = inbox.call{value: 1e9}(abi.encodeWithSignature("append(bytes32)", receiver));
        require(!tooSmall && vault.INBOX().count() == 0);
        vm.prank(a); (bool okA,) = inbox.call{value: 2e9}(abi.encodeWithSignature("append(bytes32)", receiver));
        require(okA);
        bytes32 first = sha256(abi.encodePacked("ranvier/tao-deposit/v1", bytes1(0), vault.instance(), bytes32(0), uint64(0), receiver, bytes32((uint256(1) << 200) | uint256(uint160(a))), uint64(2)));
        (bytes32 digestA, uint128 totalA) = vault.INBOX().prefix(1);
        require(digestA == first && totalA == 2);
        vm.prank(b); (bool okB,) = inbox.call{value: 3e9}(abi.encodeWithSignature("append(bytes32)", receiver));
        require(okB);
        bytes32 second = sha256(abi.encodePacked("ranvier/tao-deposit/v1", bytes1(0), vault.instance(), first, uint64(1), receiver, bytes32((uint256(1) << 200) | uint256(uint160(b))), uint64(3)));
        (bytes32 digestB, uint128 totalB) = vault.INBOX().prefix(2);
        require(digestB == second && totalB == 5);
    }
    function testDepositInvalidMappingAndFailedDeltaRollBack() public {
        address inbox = address(vault.INBOX());
        address zeroMapped = address(0x333); address other = address(0x444);
        vm.deal(zeroMapped, 3e9); vm.deal(other, 3e9);
        vm.prank(zeroMapped);
        (bool ok,) = inbox.call{value: 2e9}(abi.encodeWithSignature("append(bytes32)", bytes32(uint256(7))));
        require(!ok && vault.INBOX().count() == 0 && address(vault).balance == 1e9);
        vm.etch(address(0x80e), address(new BrokenBalanceMock()).code);
        vm.prank(other);
        (ok,) = inbox.call{value: 2e9}(abi.encodeWithSignature("append(bytes32)", bytes32(uint256(7))));
        require(!ok && vault.INBOX().count() == 0 && address(vault).balance == 1e9 && other.balance == 3e9);
    }
    function testForcedDiscardAdvancesCursorAndOverdueFreezes() public {
        vm.deal(address(this), 10 ether);
        vault.QUEUE().enqueue{value: 3}(hex"11");
        (bool preClose,) = address(vault.QUEUE()).call(abi.encodeWithSignature("claimEscapedFee(uint256)", 0));
        require(!preClose && vault.QUEUE().feeBalance() == 3);
        vm.roll(102);
        bytes memory e = hex"01"; V.Transition memory t = transition(e);
        t.postRoot = t.preRoot; t.forcedTo = 1;
        (t.forcedAccTo,,,) = vault.QUEUE().checkpoints(1);
        vm.prank(address(123),address(123));
        (bool accepted,) = address(vault).call(abi.encodeCall(vault.submitV3,(t,e,hex"01")));
        require(!accepted && vault.QUEUE().cursor() == 0 && vault.QUEUE().feeCredit(address(123)) == 0);
        require(vault.QUEUE().feeBalance() == 3);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        require(vault.QUEUE().cursor() == 1 && vault.acceptedRoot() == t.preRoot);
        require(vault.QUEUE().feeCredit(address(123)) == 3 && vault.QUEUE().feeBalance() == 3);
        FeeReceiver feePayer = new FeeReceiver(address(vault.QUEUE()));
        feePayer.enqueue{value: 3}();
        require(vault.QUEUE().feeBalance() == 6 && vault.QUEUE().feeCredit(address(123)) == 3);
        address depositor = address(0x111); address inbox = address(vault.INBOX());
        vm.deal(depositor, 2e9); vm.prank(depositor);
        (bool sent,) = inbox.call{value: 2e9}(abi.encodeWithSignature("append(bytes32)", bytes32(uint256(7))));
        require(sent);
        vm.roll(block.number + vault.EXPIRY_WINDOW());
        (bool early,) = address(vault).call(abi.encodeCall(vault.triggerEscape,()));
        require(!early && !vault.escaped());
        vm.roll(block.number + 1);
        address queue = address(vault.QUEUE());
        vm.deal(depositor, 2e9);
        vm.prank(depositor);
        (bool blocked,) = inbox.call{value: 2e9}(abi.encodeWithSignature("append(bytes32)", bytes32(uint256(7))));
        require(!blocked && vault.INBOX().count() == 1 && depositor.balance == 2e9);
        uint256 beforeEnqueue = address(this).balance;
        (blocked,) = queue.call{value: 3}(abi.encodeWithSignature("enqueue(bytes)", hex"13"));
        require(!blocked && vault.QUEUE().tail() == 2 && address(this).balance == beforeEnqueue);
        t = transition(e); t.postRoot = bytes32(uint256(99)); t.forcedFrom = 1; t.forcedTo = 2;
        (t.forcedAccTo,,,) = vault.QUEUE().checkpoints(2);
        t.newBoundary.depositsCount = 1;
        (t.newBoundary.depositsDigest, t.newBoundary.depositsCumulative) = vault.INBOX().prefix(1);
        t.newBoundary.supply = t.newBoundary.depositsCumulative;
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        vault.triggerEscape();
        require(vault.escaped() && vault.QUEUE().closed() && vault.frozenInboxTail() == 1);
        vm.prank(depositor);
        (blocked,) = inbox.call{value: 2e9}(abi.encodeWithSignature("append(bytes32)", bytes32(uint256(7))));
        require(!blocked && vault.INBOX().count() == 1 && depositor.balance == 2e9);
        (blocked,) = queue.call{value: 3}(abi.encodeWithSignature("enqueue(bytes)", hex"13"));
        require(!blocked && vault.QUEUE().tail() == 2 && address(this).balance == beforeEnqueue);
        require(vault.QUEUE().feeCredit(address(123)) == 3);
        (bool consumedRefund,) = queue.call(abi.encodeWithSignature("claimEscapedFee(uint256)", 0));
        require(!consumedRefund);
        (bool upperBound,) = queue.call(abi.encodeWithSignature("claimEscapedFee(uint256)", 2));
        require(!upperBound);
        vm.prank(address(0x555));
        (bool marked,) = queue.call(abi.encodeWithSignature("claimEscapedFee(uint256)", 1));
        require(marked && vault.QUEUE().feeCredit(address(feePayer)) == 3 && vault.QUEUE().feeBalance() == 6);
        (bool replay,) = address(vault.QUEUE()).call(abi.encodeWithSignature("claimEscapedFee(uint256)", 1));
        require(!replay);
        (bool failed,) = address(feePayer).call(abi.encodeCall(feePayer.withdraw,()));
        require(!failed && vault.QUEUE().feeCredit(address(feePayer)) == 3 && vault.QUEUE().feeBalance() == 6);
        feePayer.setAccept(); feePayer.withdraw();
        require(address(feePayer).balance == 3 && !feePayer.reentered() && vault.QUEUE().feeBalance() == 3);
        require(vault.QUEUE().feeCredit(address(feePayer)) == 0);
        (bool twice,) = address(feePayer).call(abi.encodeCall(feePayer.withdraw,()));
        require(!twice && vault.QUEUE().feeBalance() == 3);
        vm.prank(address(123));
        (bool withdrawn,) = queue.call(abi.encodeWithSignature("withdrawFeeCredit()"));
        require(withdrawn);
        require(vault.QUEUE().feeBalance() == 0 && vault.QUEUE().feeCredit(address(123)) == 0);
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
    }
    function testPartialVariableFeesAndForcedSurplus() public {
        vm.deal(address(this), 10 ether);
        vault.QUEUE().enqueue{value: 3}(hex"11");
        vault.QUEUE().enqueue{value: 4}(hex"1122");
        address queue = address(vault.QUEUE());
        ForceEther force = new ForceEther{value: 5}(); force.sendTo(payable(queue));
        require(address(queue).balance == 12 && vault.QUEUE().feeBalance() == 7);
        vm.roll(102); bytes memory e = hex"01"; V.Transition memory t = transition(e);
        t.postRoot = t.preRoot; t.forcedTo = 1;
        (t.forcedAccTo,,,) = vault.QUEUE().checkpoints(1);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        require(vault.QUEUE().feeCredit(address(123)) == 3 && vault.QUEUE().feeBalance() == 7);
        vm.prank(address(123));
        (bool ok,) = queue.call(abi.encodeWithSignature("withdrawFeeCredit()"));
        require(ok && vault.QUEUE().feeBalance() == 4 && address(queue).balance == 9);
    }
    function testInstanceDerivationAndBornPair() public view {
        bytes32 domain = keccak256("ranvier/v3-instance/v1");
        bytes32 fixedVector = keccak256(abi.encode(domain, uint256(42), address(0x1234), bytes32(uint256(4)), bytes32(uint256(1))));
        require(fixedVector == 0x93c6f2bb02c2cbda5178256c89108d74969851b8d6731c38db33ea1df7ba39c3);
        bytes32 actual = keccak256(abi.encode(domain, block.chainid, address(vault), vault.vkey(), vault.genesisRoot()));
        require(vault.instance() == actual && vault.INBOX().instance() == actual);
        require(vault.fullSpecSha3() == bytes32(uint256(2)));
        require(vault.exitPolicyHash() == 0x9200b22a40290716b1a163d81fd8e4392a6526d6fa6d72c19f4f4b2126ca0808);
        require(vault.executionSpecHash() == 0xc4fa450060255adb8bdeba5a7659488ccfadfcbcd075c6f9ad0ff62dac938012);
        require(actual != keccak256(abi.encode(domain, block.chainid+1, address(vault), vault.vkey(), vault.genesisRoot())));
        require(actual != keccak256(abi.encode(domain, block.chainid, address(0x1234), vault.vkey(), vault.genesisRoot())));
        require(actual != keccak256(abi.encode(domain, block.chainid, address(vault), vault.vkey(), bytes32(uint256(8)))));
    }
    function testCrossInstanceSubmissionReverts() public {
        bytes memory e = hex"01"; V.Transition memory t = transition(e);
        bytes32 domain = keccak256("ranvier/v3-instance/v1");
        t.instance = keccak256(abi.encode(domain, block.chainid + 1, address(vault), vault.vkey(), vault.genesisRoot()));
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        t.instance = keccak256(abi.encode(domain, block.chainid, address(0x1234), vault.vkey(), vault.genesisRoot()));
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        t.instance = keccak256(abi.encode(domain, block.chainid, address(vault), vault.vkey(), bytes32(uint256(8))));
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        t.instance = vault.instance();
        t.executionSpecDigest = bytes32(uint256(2)); // raw full-spec SHA3 is not the commitment.
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        // The superseded inner-domain hash must not authenticate a v3 PV.
        t.executionSpecDigest = 0x6fc6a370e49d874c2aefab78988b4028e0f13e124226778f2bf054e469fe01a0;
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        require(vault.acceptedHeight() == 0 && vault.acceptedHead() == bytes32(0) && vault.QUEUE().cursor() == 0);
        t.executionSpecDigest = 0xc4fa450060255adb8bdeba5a7659488ccfadfcbcd075c6f9ad0ff62dac938012;
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        require(vault.acceptedHeight() == 1 && vault.acceptedHead() == sha256(V.encode(t)));
    }
    function testAnchorAndDirectCallerGuards() public {
        bytes memory e = hex"01"; V.Transition memory t = transition(e);
        t.anchorBlock = block.number;
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        vm.roll(250); t.anchorBlock = 100;
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        t.anchorBlock = block.number - 1;
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(124)); vault.submitV3(t,e,"");
        vm.etch(address(123), hex"ef01000000000000000000000000000000000000000001");
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
    }
    function testFrozenEscapeAccountingWithTestResolver() public {
        address depositor = address(0x111); address inbox = address(vault.INBOX());
        vm.deal(depositor, 14e9); vm.prank(depositor);
        (bool sent,) = inbox.call{value: 10e9}(abi.encodeWithSignature("append(bytes32)", bytes32(uint256(7))));
        require(sent);
        vm.roll(103); bytes memory e = hex"01"; V.Transition memory t = transition(e);
        t.newBoundary.depositsCount = 1;
        (t.newBoundary.depositsDigest, t.newBoundary.depositsCumulative) = vault.INBOX().prefix(1);
        t.newBoundary.supply = 10;
        t.inputCount = 1; t.keptCount = 1; t.postVersion = 1;
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        // A second deposit is unconsumed and reserved for its eventual refund.
        vm.prank(depositor);
        (sent,) = inbox.call{value: 4e9}(abi.encodeWithSignature("append(bytes32)", bytes32(uint256(7))));
        require(sent);
        vm.deal(address(this), 3); vault.QUEUE().enqueue{value: 3}(hex"11");
        vm.roll(block.number + vault.EXPIRY_WINDOW() + 1); vault.triggerEscape();
        bytes32 a = bytes32(uint256(1)); bytes32 b = bytes32(uint256(2)); bytes32 c = bytes32(uint256(3));
        (bool wrong,) = address(vault).call(abi.encodeCall(vault.claimEscape,(a, hex"01")));
        require(!wrong && !vault.escapedAccount(a) && vault.paidEscapes() == 0);
        vm.deal(address(vault), 10e9);
        (bool underbacked,) = address(vault).call(abi.encodeCall(vault.claimEscape,(a, abi.encode(a, uint64(4)))));
        require(!underbacked && !vault.escapedAccount(a) && vault.paidEscapes() == 0);
        vm.deal(address(vault), 15e9);
        vm.etch(address(0x800), address(new NoopTransferMock()).code);
        (bool noDelta,) = address(vault).call(abi.encodeCall(vault.claimEscape,(a, abi.encode(a, uint64(4)))));
        require(!noDelta && !vault.escapedAccount(a) && vault.paidEscapes() == 0);
        vm.etch(address(0x800), address(new RevertTransferMock()).code);
        (bool failedTransfer,) = address(vault).call(abi.encodeCall(vault.claimEscape,(a, abi.encode(a, uint64(4)))));
        require(!failedTransfer && !vault.escapedAccount(a) && vault.paidEscapes() == 0);
        vm.etch(address(0x800), address(new ReentrantTransferMock()).code);
        vault.claimEscape(a, abi.encode(a, uint64(4)));
        require(!vault.escapedAccount(b));
        vm.etch(address(0x800), address(new TransferMock()).code);
        (bool replay,) = address(vault).call(abi.encodeCall(vault.claimEscape,(a, abi.encode(a, uint64(4)))));
        require(!replay);
        vault.claimEscape(b, abi.encode(b, uint64(4)));
        require(address(vault).balance == 7e9 && address(0x555).balance == 8e9);
        // Four rao backs an unconsumed deposit, so reserve math permits this
        // transfer; only the frozen-supply cap prevents stealing that reserve.
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vault.claimEscape(c, abi.encode(c, uint64(4)));
        require(vault.paidEscapes() == 8 && !vault.escapedAccount(c));
        require(address(vault).balance == 7e9 && address(0x555).balance == 8e9);
        bytes32 recordedRefund = bytes32((uint256(1) << 200) | uint256(uint160(depositor)));
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vault.refundUnconsumed(0, bytes32(uint256(7)), recordedRefund, 10);
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vault.refundUnconsumed(1, bytes32(uint256(7)), bytes32(uint256(1)), 4);
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vault.refundUnconsumed(1, bytes32(uint256(7)), recordedRefund, 3);
        vault.refundUnconsumed(1, bytes32(uint256(7)), recordedRefund, 4);
        require(vault.paidUnconsumedRefunds() == 4 && depositor.balance == 4e9 && address(vault).balance == 3e9);
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vault.refundUnconsumed(1, bytes32(uint256(7)), recordedRefund, 4);
    }
    function testRefundIndexZeroAuthenticationAndRollback() public {
        address depositor = address(0x111); address inbox = address(vault.INBOX());
        bytes32 receiver = bytes32(uint256(7));
        bytes32 refund = bytes32((uint256(1) << 200) | uint256(uint160(depositor)));
        vm.deal(depositor, 4e9); vm.prank(depositor);
        (bool sent,) = inbox.call{value: 4e9}(abi.encodeWithSignature("append(bytes32)", receiver));
        require(sent);
        vm.deal(address(this), 3); vault.QUEUE().enqueue{value: 3}(hex"11");
        vm.roll(block.number + vault.EXPIRY_WINDOW() + 1); vault.triggerEscape();
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector); vault.refundUnconsumed(1, receiver, refund, 4);
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector); vault.refundUnconsumed(0, bytes32(uint256(8)), refund, 4);
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector); vault.refundUnconsumed(0, receiver, bytes32(uint256(uint160(depositor))), 4);
        vm.etch(address(0x800), address(new NoopTransferMock()).code);
        (bool ok,) = address(vault).call(abi.encodeCall(vault.refundUnconsumed,(uint64(0), receiver, refund, uint64(4))));
        require(!ok && !vault.refundedDeposit(0) && vault.paidUnconsumedRefunds() == 0);
        vm.etch(address(0x800), address(new RevertTransferMock()).code);
        (ok,) = address(vault).call(abi.encodeCall(vault.refundUnconsumed,(uint64(0), receiver, refund, uint64(4))));
        require(!ok && !vault.refundedDeposit(0) && vault.paidUnconsumedRefunds() == 0);
        vm.etch(address(0x800), address(new TransferMock()).code);
        vault.refundUnconsumed(0, receiver, refund, 4);
        require(vault.refundedDeposit(0) && vault.paidUnconsumedRefunds() == 4 && depositor.balance == 4e9);
    }
    function testOutboxClaimCrossHeadAndFreeze() public {
        address depositor = address(0x111); address inbox = address(vault.INBOX());
        vm.deal(depositor, 10e9); vm.prank(depositor);
        (bool sent,) = inbox.call{value: 10e9}(abi.encodeWithSignature("append(bytes32)", bytes32(uint256(7))));
        require(sent); vm.roll(103);
        bytes memory e = hex"01"; V.Transition memory t = transition(e);
        t.newBoundary.depositsCount = 1;
        (t.newBoundary.depositsDigest, t.newBoundary.depositsCumulative) = vault.INBOX().prefix(1);
        t.newBoundary.supply = 4; t.newBoundary.issuedWithdrawals = 6;
        S.Obligation memory leaf = S.Obligation(vault.instance(), 0, 1, 0, bytes32(uint256(9)), 0, 4, bytes32(uint256(0x777)));
        S.Obligation memory historical = S.Obligation(vault.instance(), 0, 1, 1, bytes32(uint256(10)), 0, 2, bytes32(uint256(0xaaa)));
        S.Obligation[] memory leaves = new S.Obligation[](2); leaves[0] = leaf; leaves[1] = historical;
        t.outboxCount = 2; t.outboxRoot = S.outboxRoot(leaves);
        bytes32[] memory proof = S.siblingsOf(leaves, 0);
        bytes32[] memory historicalProof = S.siblingsOf(leaves, 1);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        V.Transition memory next = transition(e); next.postRoot = bytes32(uint256(3));
        next.oldBoundary = abi.decode(abi.encode(t.newBoundary), (S.TaoBoundary));
        next.newBoundary = abi.decode(abi.encode(t.newBoundary), (S.TaoBoundary));
        next.newBoundary.supply = 2; next.newBoundary.issuedWithdrawals = 8;
        S.Obligation memory second = S.Obligation(vault.instance(), 0, 2, 0, leaf.intent, 0, 2, bytes32(uint256(0x888)));
        leaves = new S.Obligation[](1); leaves[0] = second; next.outboxCount = 1; next.outboxRoot = S.outboxRoot(leaves);
        vm.prank(address(123),address(123)); vault.submitV3(next,e,"");
        bytes32[] memory emptyProof = new bytes32[](0);
        leaf.beneficiary = bytes32(uint256(0x999));
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector); vault.claimOutbox(leaf, proof);
        leaf.beneficiary = bytes32(uint256(0x777));
        vm.etch(address(0x800), address(new RevertTransferMock()).code);
        (bool failed,) = address(vault).call(abi.encodeCall(vault.claimOutbox,(leaf, proof)));
        require(!failed && !vault.spentIntent(leaf.intent) && vault.paidWithdrawals() == 0);
        vm.etch(address(0x800), address(new TransferMock()).code);
        vault.claimOutbox(leaf, proof);
        require(vault.paidWithdrawals() == 4 && address(0x777).balance == 4e9);
        require(vault.spentPosition(1, 0) && vault.spentIntent(leaf.intent));
        vm.deal(address(this), 3); vault.QUEUE().enqueue{value: 3}(hex"11");
        vm.roll(block.number + vault.EXPIRY_WINDOW() + 1); vault.triggerEscape();
        bytes32 frozen = vault.frozenRoot();
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector); vault.claimOutbox(leaf, proof);
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector); vault.claimOutbox(second, emptyProof);
        vault.claimOutbox(historical, historicalProof);
        require(vault.frozenRoot() == frozen && vault.paidWithdrawals() == 6 && address(vault).balance == 5e9);
        require(address(0xaaa).balance == 2e9 && vault.spentPosition(1, 1));
    }
    function testIssuedRefundOutboxCap() public {
        address depositor = address(0x111); address inbox = address(vault.INBOX());
        vm.deal(depositor, 10e9); vm.prank(depositor);
        (bool sent,) = inbox.call{value: 10e9}(abi.encodeWithSignature("append(bytes32)", bytes32(uint256(7))));
        require(sent); vm.roll(103);
        bytes memory e = hex"01"; V.Transition memory t = transition(e);
        t.newBoundary.depositsCount = 1;
        (t.newBoundary.depositsDigest, t.newBoundary.depositsCumulative) = vault.INBOX().prefix(1);
        t.newBoundary.supply = 6; t.newBoundary.issuedDepositRefunds = 4;
        // Test-only inconsistent guest output: two distinct leaves total 8,
        // but issued refunds are 4; validates the independent delivery cap.
        S.Obligation[] memory leaves = new S.Obligation[](2);
        leaves[0] = S.Obligation(vault.instance(), 0, 1, 0, bytes32(uint256(20)), 1, 4, bytes32(uint256(0x777)));
        leaves[1] = S.Obligation(vault.instance(), 0, 1, 1, bytes32(uint256(21)), 1, 4, bytes32(uint256(0x888)));
        t.outboxCount = 2; t.outboxRoot = S.outboxRoot(leaves);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        vault.claimOutbox(leaves[0], S.siblingsOf(leaves, 0));
        require(vault.paidIssuedRefunds() == 4 && vault.paidWithdrawals() == 0 && address(vault).balance == 7e9);
        bytes32[] memory secondProof = S.siblingsOf(leaves, 1);
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector); vault.claimOutbox(leaves[1], secondProof);
        require(!vault.spentPosition(1,1) && !vault.spentIntent(leaves[1].intent));
    }
    function testGrossFeeCountersAndNonnegativeHolder() public {
        bytes memory e = hex"01"; V.Transition memory t = transition(e);
        // Synthetic accepted proof to exercise L1 arithmetic only; this is not
        // a guest or native holder-balance proof.
        t.newBoundary.escrowDeposited = 10; t.newBoundary.escrowRefunded = 1;
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        t.newBoundary.escrowRefunded = 0; t.newBoundary.feeAccountTransferred = 10;
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        V.Transition memory next = transition(e); next.postRoot = bytes32(uint256(3));
        next.oldBoundary = abi.decode(abi.encode(t.newBoundary), (S.TaoBoundary));
        next.newBoundary = abi.decode(abi.encode(t.newBoundary), (S.TaoBoundary));
        // R=5 > G=2 for this batch, while cumulative H = 12-5 = 7.
        next.newBoundary.feeAccountTransferred += 2; next.newBoundary.escrowRefunded += 5;
        vm.prank(address(123),address(123)); vault.submitV3(next,e,"");
        (,,,,,,uint128 fees,,uint128 refunds) = vault.acceptedBoundary();
        require(fees == 12 && refunds == 5 && fees-refunds == 7);
    }
    function testAlphaEmptyIsMandatory() public {
        require(vault.ALPHA_EMPTY() == 0x62a55f8885b504f931cde06ce0d7a89bcbeb7312aa25022c052acaf7cf337fa7);
        bytes memory e = hex"01"; V.Transition memory t = transition(e);
        t.alphaEffects = bytes32(0);
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        require(vault.acceptedHeight() == 0);
        t.alphaEffects = vault.ALPHA_EMPTY();
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        require(vault.acceptedHeight() == 1);
    }
    function testNoProgressAndDaMismatch() public {
        bytes memory e = hex"01"; V.Transition memory t = transition(e); t.postRoot=t.preRoot;
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        t.postRoot=bytes32(uint256(9));
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,hex"02","");
    }
}
