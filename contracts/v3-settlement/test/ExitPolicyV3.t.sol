// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;
import {ExitPolicyV3 as P} from "../src/ExitPolicyV3.sol";
contract PolicyHarness {
    function parse(bytes memory b) external pure returns (P.Limits memory) { return P.parse(b); }
    function policyHash(bytes memory b) external pure returns (bytes32) { return P.policyHash(b); }
}
contract ExitPolicyV3Test {
    function testCanonicalAndInvalidBytes() public {
        PolicyHarness h = new PolicyHarness();
        bytes memory good = hex"000001020304050800000000000000004001000000000000100000000000000001000000000000";
        require(good.length == 39);
        require(h.policyHash(good) == 0x9200b22a40290716b1a163d81fd8e4392a6526d6fa6d72c19f4f4b2126ca0808);
        P.Limits memory x = h.parse(good);
        require(x.maxRows == 8 && x.maxCalldata == 81920 && x.maxValue == 4096 && x.maxSiblings == 256);
        for (uint256 i; i < good.length; ++i) {
            bytes memory changed = bytes.concat(good);
            changed[i] = bytes1(uint8(changed[i]) ^ 1);
            (bool ok,) = address(h).call(abi.encodeCall(h.parse,(changed))); require(!ok);
        }
        bytes memory extra = bytes.concat(good, hex"00");
        (bool acceptsExtra,) = address(h).call(abi.encodeCall(h.parse,(extra))); require(!acceptsExtra);
        bytes memory short = new bytes(38); for (uint256 i; i < 38; ++i) short[i] = good[i];
        (bool acceptsShort,) = address(h).call(abi.encodeCall(h.parse,(short))); require(!acceptsShort);
    }
}
