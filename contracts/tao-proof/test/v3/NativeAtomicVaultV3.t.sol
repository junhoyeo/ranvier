// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;
import {NativeAtomicVaultV3} from "../../src/v3/NativeAtomicVaultV3.sol";
import {AtomicAdmissionV3} from "../../src/v3/AtomicAdmissionV3.sol";
import {V3Transition as V} from "../../src/v3/V3Transition.sol";
import {DAEnvelopeCommitment as DA} from "../../src/v3/DAEnvelopeCommitment.sol";
interface Vm { function roll(uint256) external; function chainId(uint256) external; function prank(address,address) external; function expectRevert(bytes4) external; }
contract TestVerifier { function verifyProof(bytes32, bytes calldata, bytes calldata proof) external pure { require(proof.length == 0, "proof"); } }
contract NativeAtomicVaultV3Test {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    NativeAtomicVaultV3 vault;
    function setUp() public {
        vm.chainId(42); vm.roll(100);
        TestVerifier verifier = new TestVerifier();
        AtomicAdmissionV3.QueueConfig memory c = AtomicAdmissionV3.QueueConfig(1,1,1,1,100,100,10,100,100,1);
        vault = new NativeAtomicVaultV3(c, 2, 100, 1, 1000, bytes32(uint256(1)), 0,
            bytes32(uint256(2)), bytes32(uint256(3)), address(verifier), address(verifier).codehash,
            bytes32(uint256(4)), 0, 1, 100, 10);
    }
    function transition(bytes memory envelope) private view returns (V.Transition memory t) {
        t.chainId = block.chainid; t.vault = address(vault); t.queue = address(vault.QUEUE());
        t.instance = vault.instance(); t.executionSpecDigest = vault.executionSpecHash();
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
    function testNoProgressAndDaMismatch() public {
        bytes memory e = hex"01"; V.Transition memory t = transition(e); t.postRoot=t.preRoot;
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,e,"");
        t.postRoot=bytes32(uint256(9));
        vm.expectRevert(AtomicAdmissionV3.Invalid.selector);
        vm.prank(address(123),address(123)); vault.submitV3(t,hex"02","");
    }
}
