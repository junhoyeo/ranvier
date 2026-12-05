// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

/// Pure inclusion only. A matching root is not evidence of an accepted proof or payout authority.
library TaoInclusion {
    function verify(bytes memory leaf, uint64 count, uint64 index, bytes32[] memory siblings, bytes32 root)
        internal
        pure
        returns (bool)
    {
        if (leaf.length != 160 || count == 0 || index >= count || root == bytes32(0)) return false;
        bytes memory domain = "ranvier/tao-obligation/leaf/v1\x00";
        for (uint256 i; i < domain.length; ++i) {
            if (leaf[i] != domain[i]) return false;
        }
        uint64 leafIndex;
        uint64 amount;
        bytes32 beneficiary;
        assembly {
            leafIndex := shr(192, mload(add(leaf, 111)))
            amount := shr(192, mload(add(leaf, 152)))
            beneficiary := mload(add(leaf, 160))
        }
        if (leafIndex != index || uint8(leaf[119]) > 1 || amount == 0 || beneficiary == bytes32(0)) return false;
        bytes32 digest = sha256(leaf);
        uint256 width = count;
        uint256 position = index;
        uint256 used;
        while (width > 1) {
            if ((position & 1) == 1) {
                if (used == siblings.length) return false;
                digest = sha256(abi.encodePacked("ranvier/tao-obligation/node/v1", bytes1(0), siblings[used++], digest));
            } else if (position + 1 < width) {
                if (used == siblings.length) return false;
                digest = sha256(abi.encodePacked("ranvier/tao-obligation/node/v1", bytes1(0), digest, siblings[used++]));
            }
            position /= 2;
            width = width / 2 + width % 2;
        }
        return used == siblings.length && digest == root;
    }
}
