// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;
import {WitnessBoundsV3} from "../src/WitnessBoundsV3.sol";
import {TaoExitBalance as B} from "aptos-jmt/src/TaoExitBalance.sol";
import {AptosSparseMerkle as J} from "aptos-jmt/src/AptosSparseMerkle.sol";
import {JmtEscapeAdapterV3} from "../src/JmtEscapeAdapterV3.sol";
import {NativeAtomicVaultV3} from "../src/NativeAtomicVaultV3.sol";
import {AtomicAdmissionV3} from "../src/AtomicAdmissionV3.sol";
interface TestVm { function chainId(uint256) external; function deal(address,uint256) external; }
contract BoundsVerifier { function verifyProof(bytes32,bytes calldata,bytes calldata) external pure {} }
contract ActualAdapterHarness is JmtEscapeAdapterV3 {
    error ProfileReached();
    constructor(QueueConfig memory c, address verifier, uint32 cap)
        payable NativeAtomicVaultV3(c, 2, 100, 1, 1000, bytes32(uint256(1)), 0,
            bytes32(uint256(2)), verifier, verifier.codehash, bytes32(uint256(4)), 10, 2, 1)
        JmtEscapeAdapterV3(cap, 8, 256, 4096) {}
    function freezeForTest() external { escaped = true; }
    function _assertPinnedEscapeProfile(bytes32, uint64) internal pure override { revert ProfileReached(); }
}

contract BoundsHarness {
    uint256 immutable maxCall;
    constructor(uint256 cap) { maxCall = cap; }
    function check(bytes32, bytes calldata witness) external view {
        require(msg.data.length <= maxCall, "call cap");
        uint256 offset; assembly ("memory-safe") { offset := witness.offset }
        require(offset == 100 && msg.data.length == 100 + ((witness.length + 31) & ~uint256(31)), "outer ABI");
        WitnessBoundsV3.check(witness, 8, 4096, 256);
    }
}
contract WitnessBoundsV3Test {
    BoundsHarness h;
    TestVm constant vm = TestVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    // Current wire format has five balance rows plus recipient, exactly six.
    event Size(uint256 sixRowsFullCall);
    function setUp() public { h = new BoundsHarness(81920); }
    function row(uint256 n, uint256 valueLen) internal pure returns (B.Row memory r) {
        r.exists = true; r.value = new bytes(valueLen); r.proof.siblings = new bytes32[](n);
    }
    function proof(uint256 n) internal pure returns (J.Proof memory p) { p.siblings = new bytes32[](n); }
    function witness(uint256 siblingCount, uint256 valueLen) internal pure returns (bytes memory) {
        B.Witness memory b;
        b.legacy=row(siblingCount,valueLen); b.conversion=row(siblingCount,valueLen);
        b.pairing=row(siblingCount,valueLen); b.primary=row(siblingCount,valueLen); b.metadata=row(siblingCount,valueLen);
        return abi.encode(b, new bytes(valueLen), proof(siblingCount));
    }
    function callCheck(bytes memory encoded) internal view returns (bool ok) {
        (ok,) = address(h).staticcall(abi.encodeCall(h.check,(bytes32(0), encoded)));
    }
    function testActualSixProofMaximum() public {
        bytes memory encoded = witness(256,4096);
        uint256 actual = abi.encodeCall(h.check,(bytes32(0), encoded)).length;
        emit Size(actual);
        require(actual == 75716 && actual <= 81920 && callCheck(encoded));
    }
    function testIndividualCapsAndBadOffsets() public view {
        require(callCheck(witness(256,4096)));
        require(!callCheck(witness(257,0)));
        require(!callCheck(witness(0,4097)));
        bytes memory b = witness(0,0);
        assembly ("memory-safe") { mstore(add(b, 32), not(0)) }
        require(!callCheck(b));
        b = witness(0,0);
        assembly ("memory-safe") { mstore(add(b, 64), 96) }
        require(!callCheck(b));
        // First row begins at payload offset 256: corrupt its bytes offset,
        // then its proof offset, then the proof's sibling-array length.
        b = witness(0,0);
        assembly ("memory-safe") { mstore(add(b, 320), not(0)) }
        require(!callCheck(b));
        b = witness(0,0);
        assembly ("memory-safe") { mstore(add(b, 352), 96) }
        require(!callCheck(b));
        b = witness(0,0);
        assembly ("memory-safe") { mstore(add(b, 544), not(0)) }
        require(!callCheck(b));
        b = bytes.concat(witness(0,0), hex"00");
        require(!callCheck(b));
    }
    function testActualAdapterChecksBeforeDecodeAndProfile() public {
        vm.chainId(42); vm.deal(address(this), 3e9);
        BoundsVerifier verifier = new BoundsVerifier();
        AtomicAdmissionV3.QueueConfig memory c = AtomicAdmissionV3.QueueConfig(1,1,1,1,100,100,10,100,100,1);
        bytes memory b = witness(0,1);
        bytes memory full = abi.encodeWithSignature("claimEscape(bytes32,bytes)", bytes32(uint256(9)), b);
        ActualAdapterHarness adapter = new ActualAdapterHarness{value: 1e9}(c, address(verifier), uint32(full.length));
        adapter.freezeForTest();
        (bool ok, bytes memory err) = address(adapter).call(full);
        require(!ok && bytes4(err) == ActualAdapterHarness.ProfileReached.selector);
        (ok,err) = address(adapter).call(bytes.concat(full,hex"00"));
        require(!ok && bytes4(err) == AtomicAdmissionV3.Invalid.selector);
        // A malformed boolean must not reach the profile or dynamic decoder.
        b = witness(0,1); assembly ("memory-safe") { mstore(add(b, 288), 2) }
        (ok,err) = address(adapter).call(abi.encodeWithSignature("claimEscape(bytes32,bytes)", bytes32(uint256(9)), b));
        require(!ok && bytes4(err) == WitnessBoundsV3.InvalidWitness.selector);
        // Nonzero padding within the first row value is noncanonical.
        b = witness(0,1); b[385] = 0x01;
        (ok,err) = address(adapter).call(abi.encodeWithSignature("claimEscape(bytes32,bytes)", bytes32(uint256(9)), b));
        require(!ok && bytes4(err) == WitnessBoundsV3.InvalidWitness.selector);
        b = witness(0,1); assembly ("memory-safe") { mstore(add(b, 320), not(0)) }
        (ok,err) = address(adapter).call(abi.encodeWithSignature("claimEscape(bytes32,bytes)", bytes32(uint256(9)), b));
        require(!ok && bytes4(err) == WitnessBoundsV3.InvalidWitness.selector);
        require(!adapter.escapedAccount(bytes32(uint256(9))) && adapter.paidEscapes() == 0);
        ActualAdapterHarness fullCap = new ActualAdapterHarness{value: 1e9}(c, address(verifier), 81920);
        fullCap.freezeForTest();
        // This input is canonical in both calls; only the configured cap differs.
        b = witness(0,33);
        bytes memory canonicalOver = abi.encodeWithSignature("claimEscape(bytes32,bytes)", bytes32(uint256(9)), b);
        require(full.length == 2180 && canonicalOver.length == 2372);
        (ok,err) = address(adapter).call(canonicalOver);
        require(!ok && bytes4(err) == AtomicAdmissionV3.Invalid.selector);
        (ok,err) = address(fullCap).call(canonicalOver);
        require(!ok && bytes4(err) == ActualAdapterHarness.ProfileReached.selector);
        b = witness(256,4096);
        (ok,err) = address(fullCap).call(abi.encodeWithSignature("claimEscape(bytes32,bytes)", bytes32(uint256(9)), b));
        require(!ok && bytes4(err) == ActualAdapterHarness.ProfileReached.selector);
        b = witness(257,0);
        (ok,err) = address(fullCap).call(abi.encodeWithSignature("claimEscape(bytes32,bytes)", bytes32(uint256(9)), b));
        require(!ok && bytes4(err) == WitnessBoundsV3.InvalidWitness.selector);
        b = witness(0,4097);
        (ok,err) = address(fullCap).call(abi.encodeWithSignature("claimEscape(bytes32,bytes)", bytes32(uint256(9)), b));
        require(!ok && bytes4(err) == WitnessBoundsV3.InvalidWitness.selector);
        b = witness(0,0);
        bytes memory truncated = new bytes(b.length - 1);
        for (uint256 i; i < truncated.length; ++i) truncated[i] = b[i];
        (ok,err) = address(fullCap).call(abi.encodeWithSignature("claimEscape(bytes32,bytes)", bytes32(uint256(9)), truncated));
        require(!ok && bytes4(err) == WitnessBoundsV3.InvalidWitness.selector);
    }
    function testConstructorMinimumCalldataLimit() public {
        vm.chainId(42); vm.deal(address(this), 2e9);
        BoundsVerifier verifier = new BoundsVerifier();
        AtomicAdmissionV3.QueueConfig memory c = AtomicAdmissionV3.QueueConfig(1,1,1,1,100,100,10,100,100,1);
        try new ActualAdapterHarness{value: 1e9}(c, address(verifier), 1987) returns (ActualAdapterHarness) {
            revert("1987 accepted");
        } catch {}
        ActualAdapterHarness minAdapter = new ActualAdapterHarness{value: 1e9}(c, address(verifier), 1988);
        minAdapter.freezeForTest();
        bytes memory callData = abi.encodeWithSignature("claimEscape(bytes32,bytes)", bytes32(uint256(9)), witness(0,0));
        require(callData.length == 1988);
        (bool ok, bytes memory err) = address(minAdapter).call(callData);
        require(!ok && bytes4(err) == ActualAdapterHarness.ProfileReached.selector);
    }
    function testCallLengthCapAndPlusOne() public {
        bytes memory b = witness(0,0);
        bytes memory raw = abi.encodeCall(h.check,(bytes32(0), b));
        // Calldata for this canonical ABI is 4 modulo 32, so exactly 81920
        // cannot be canonical. Trailing bytes exercise the outer cap guard.
        bytes memory atCap = bytes.concat(raw, new bytes(81920 - raw.length));
        bytes memory over = bytes.concat(atCap, hex"00");
        (bool ok,) = address(h).staticcall(atCap); require(!ok);
        (ok,) = address(h).staticcall(over); require(!ok);
        BoundsHarness exact = new BoundsHarness(raw.length);
        (ok,) = address(exact).staticcall(raw); require(ok);
        (ok,) = address(exact).staticcall(bytes.concat(raw,hex"00")); require(!ok);
    }
}
