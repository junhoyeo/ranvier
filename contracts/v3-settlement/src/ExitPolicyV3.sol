// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

/// Draft #283 ExitSpecV1 BCS parser and owner-selected component hash.
/// It does not authenticate policy inclusion in a qualified ExecutionSpec.
library ExitPolicyV3 {
    error InvalidPolicy();
    struct Limits { uint64 maxRows; uint64 maxCalldata; uint64 maxValue; uint64 maxSiblings; }

    function u64le(bytes memory b, uint256 pos) private pure returns (uint64 n) {
        for (uint256 i; i < 8; ++i) n |= uint64(uint8(b[pos + i])) << (8 * i);
    }

    function policyHash(bytes memory b) internal pure returns (bytes32) {
        parse(b);
        return keccak256(bytes.concat("ranvier/exit-policy/v1", b));
    }

    function parse(bytes memory b) internal pure returns (Limits memory l) {
        // One encoding variant and six ordered row variants, each one-byte BCS
        // enum index. Exact length rejects trailing, truncated and overlong BCS.
        if (b.length != 39 || b[0] != 0 || b[1] != 0 || b[2] != 0x01 || b[3] != 0x02
            || b[4] != 0x03 || b[5] != 0x04 || b[6] != 0x05) revert InvalidPolicy();
        l = Limits(u64le(b, 7), u64le(b, 15), u64le(b, 23), u64le(b, 31));
        if (l.maxRows != 8 || l.maxCalldata != 81920 || l.maxValue != 4096 || l.maxSiblings != 256) {
            revert InvalidPolicy();
        }
    }
}
