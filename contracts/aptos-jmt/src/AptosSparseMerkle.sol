// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.30;

/// @notice Experimental Aptos sparse proof primitive. Not an exit authorization.
/// @dev Callers MUST derive the key and interpret the returned value themselves.
library AptosSparseMerkle {
    bytes32 internal constant KEY_SEED = 0x14715f27d7ab9aad7041a4809fbb1dc5bcd80e0c5ee58c18469f1fde7bd347e4;
    bytes32 internal constant VALUE_SEED = 0xf23de2fd4cb9705bff983c28e48638d29707ad5e0fc73d5db94b50dfd36dbcfa;
    bytes32 internal constant LEAF_SEED = 0x9df5ce426e6c3cc7a648886c12b661d7d87cba44ce9b7c3b8579bac5b8e8519b;
    bytes32 internal constant NODE_SEED = 0x6738db124643f427d7b7d92c0cc11ac9ef1caaaaec2ac77145646e1d293e6b38;
    bytes32 internal constant PLACEHOLDER = 0x5350415253455f4d45524b4c455f504c414345484f4c4445525f484153480000;
    address internal constant FIPS_SHA3_256 = address(0x400);
    error InvalidProof();
    error InvalidValue();
    error HashUnavailable();

    struct Proof {
        bool hasLeaf;
        bytes32 leafKey;
        bytes32 leafValueHash;
        bytes32[] siblings; // root to leaf
    }

    function sha3(bytes memory input) internal view returns (bytes32 digest) {
        (bool ok, bytes memory result) = FIPS_SHA3_256.staticcall(input);
        if (!ok || result.length != 32) revert HashUnavailable();
        digest = abi.decode(result, (bytes32));
    }

    /// Validate canonical BCS StateValue and return the offset and length of its data.
    function dataBounds(bytes memory persisted) internal pure returns (uint256 offset, uint256 length) {
        if (persisted.length < 2) revert InvalidValue();
        uint8 variant = uint8(persisted[0]);
        if (variant > 1) revert InvalidValue();
        uint256 shift;
        offset = 1;
        uint256 encoded;
        while (true) {
            if (offset >= persisted.length || shift > 28) revert InvalidValue();
            uint8 b = uint8(persisted[offset++]);
            if (shift == 28 && (b & 0xf0) != 0) revert InvalidValue();
            encoded |= uint256(b & 0x7f) << shift;
            if ((b & 0x80) == 0) {
                if (shift != 0 && b == 0) revert InvalidValue();
                break;
            }
            shift += 7;
        }
        length = encoded;
        if (length > 0x7fffffff || length > persisted.length - offset) revert InvalidValue();
        uint256 end = offset + length;
        if (variant == 0) {
            if (end != persisted.length) revert InvalidValue();
        } else {
            if (end >= persisted.length) revert InvalidValue();
            uint8 metadata = uint8(persisted[end]);
            if (metadata == 0) {
                if (persisted.length - end != 17) revert InvalidValue();
            } else if (metadata == 1) {
                if (persisted.length - end != 25) revert InvalidValue();
                bool nonzero;
                for (uint256 i = end + 9; i < end + 17; ++i) {
                    nonzero = nonzero || persisted[i] != 0;
                }
                if (!nonzero) revert InvalidValue();
            } else {
                revert InvalidValue();
            }
        }
    }

    /// `physicalKey` must be independently constructed from the operation, not
    /// supplied as an unconstrained witness; `persisted` must be interpreted by caller.
    function verify(bytes32 root, bytes memory physicalKey, bool exists, bytes memory persisted, Proof memory proof)
        internal
        view
        returns (bool)
    {
        uint256 n = proof.siblings.length;
        if (n > 256) revert InvalidProof();
        bytes32 key = sha3(bytes.concat(KEY_SEED, physicalKey));
        if (exists) {
            dataBounds(persisted);
            if (
                !proof.hasLeaf || proof.leafKey != key
                    || proof.leafValueHash != sha3(bytes.concat(VALUE_SEED, persisted))
            ) {
                revert InvalidProof();
            }
        } else {
            if (persisted.length != 0) revert InvalidProof();
            if (proof.hasLeaf) {
                if (proof.leafKey == key) revert InvalidProof();
                if (n != 0 && (uint256(proof.leafKey ^ key) >> (256 - n)) != 0) revert InvalidProof();
            } else if (proof.leafKey != 0 || proof.leafValueHash != 0) {
                revert InvalidProof();
            }
        }
        bytes32 hash = proof.hasLeaf ? sha3(bytes.concat(LEAF_SEED, proof.leafKey, proof.leafValueHash)) : PLACEHOLDER;
        for (uint256 i = n; i > 0;) {
            unchecked {
                --i;
            }
            bytes32 sibling = proof.siblings[i];
            bool right = ((uint256(key) >> (255 - i)) & 1) != 0;
            hash = right ? sha3(bytes.concat(NODE_SEED, sibling, hash)) : sha3(bytes.concat(NODE_SEED, hash, sibling));
        }
        if (hash != root) revert InvalidProof();
        return true;
    }
}
