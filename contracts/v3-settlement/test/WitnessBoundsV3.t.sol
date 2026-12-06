// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;
import {WitnessBoundsV3} from "../src/WitnessBoundsV3.sol";
import {TaoExitBalance as B} from "aptos-jmt/src/TaoExitBalance.sol";
import {AptosSparseMerkle as J} from "aptos-jmt/src/AptosSparseMerkle.sol";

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
    // Hypothetical future seven-balance-row ABI plus recipient = eight proofs.
    // The current wire format has five balance rows plus recipient, exactly six.
    struct SevenRows { B.Row a; B.Row b; B.Row c; B.Row d; B.Row e; B.Row f; B.Row g; }
    event Sizes(uint256 sixRowsFullCall, uint256 hypotheticalEightRowsFullCall);
    function setUp() public { h = new BoundsHarness(131072); }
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
    function testActualAndHypotheticalEightProofMaxima() public {
        bytes memory encoded = witness(256,4096);
        uint256 actual = abi.encodeCall(h.check,(bytes32(0), encoded)).length;
        SevenRows memory x;
        x.a=row(256,4096); x.b=row(256,4096); x.c=row(256,4096); x.d=row(256,4096);
        x.e=row(256,4096); x.f=row(256,4096); x.g=row(256,4096);
        bytes memory future = abi.encode(x, new bytes(4096), proof(256));
        uint256 hypothetical = abi.encodeCall(h.check,(bytes32(0), future)).length;
        emit Sizes(actual,hypothetical);
        require(actual == 75716 && hypothetical == 100932 && hypothetical <= 131072);
        require(callCheck(encoded));
        // The current schema cannot silently accept the extra two rows.
        require(!callCheck(future));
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
    function testCallLengthCapAndPlusOne() public {
        bytes memory b = witness(0,0);
        bytes memory raw = abi.encodeCall(h.check,(bytes32(0), b));
        // Calldata for this canonical ABI is 4 modulo 32, so exactly 131072
        // cannot be canonical. Trailing bytes exercise the outer cap guard.
        bytes memory atCap = bytes.concat(raw, new bytes(131072 - raw.length));
        bytes memory over = bytes.concat(atCap, hex"00");
        (bool ok,) = address(h).staticcall(atCap); require(!ok);
        (ok,) = address(h).staticcall(over); require(!ok);
        BoundsHarness exact = new BoundsHarness(raw.length);
        (ok,) = address(exact).staticcall(raw); require(ok);
        (ok,) = address(exact).staticcall(bytes.concat(raw,hex"00")); require(!ok);
    }
}
