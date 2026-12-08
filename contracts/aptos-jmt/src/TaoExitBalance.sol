// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.30;

import {AptosSparseMerkle as JMT} from "./AptosSparseMerkle.sol";

/// @notice Experimental balance resolver. Not a claim, deployment, or payout authority.
/// @dev Caller must bind root, recipient and the new genesis/spec with flags
/// 36, 50, 67 and 68 disabled. This covers only the account's legacy CoinStore
/// and primary inline FA store, not secondary stores or contract/escrow holdings.
/// Native fixtures, target runtime and security review remain mandatory.
library TaoExitBalance {
    error InvalidEncoding();
    error UnsupportedState();
    bytes32 constant ONE = bytes32(uint256(1));
    bytes32 constant METADATA = bytes32(uint256(10));

    struct Row {
        bool exists;
        bytes value;
        JMT.Proof proof;
    }

    struct Witness {
        Row legacy;
        Row conversion;
        Row pairing;
        Row primary;
        Row metadata;
    }

    struct Tag {
        bytes32 addr;
        bytes module;
        bytes name;
    }

    struct Members {
        bool hasStore;
        bool hasConcurrent;
        bool hasDispatch;
        bool hasObjectCore;
        bool hasMetadata;
        bool hasPaired;
        bytes store;
        bytes metadata;
        bytes paired;
        bytes objectCore;
    }

    struct Cursor {
        bytes data;
        uint256 at;
        uint256 end;
    }

    function resourceKey(bytes32 owner, bytes memory tag, bool group) internal pure returns (bytes memory) {
        uint256 n = 1 + tag.length;
        if (n >= 128) revert UnsupportedState();
        return abi.encodePacked(hex"00", owner, bytes1(uint8(n)), group ? hex"02" : hex"01", tag);
    }

    function coinStoreKey(bytes32 owner) internal pure returns (bytes memory) {
        return resourceKey(
            owner,
            abi.encodePacked(
                ONE, hex"04636f696e09436f696e53746f72650107", ONE, hex"0874616f5f636f696e0754616f436f696e00"
            ),
            false
        );
    }

    function conversionKey() internal pure returns (bytes memory) {
        return resourceKey(ONE, abi.encodePacked(ONE, hex"04636f696e11436f696e436f6e76657273696f6e4d617000"), false);
    }

    function objectGroupKey(bytes32 owner) internal pure returns (bytes memory) {
        return resourceKey(owner, abi.encodePacked(ONE, hex"066f626a6563740b4f626a65637447726f757000"), true);
    }

    function mappingKey(bytes32 handle) internal pure returns (bytes memory) {
        return abi.encodePacked(hex"01", handle, ONE, hex"0874616f5f636f696e0754616f436f696e");
    }

    function data(bytes32 root, bytes memory key, Row memory row) internal view returns (bytes memory) {
        JMT.verify(root, key, row.exists, row.value, row.proof);
        if (!row.exists) return new bytes(0);
        (uint256 start, uint256 n) = JMT.dataBounds(row.value);
        bytes memory result = new bytes(n);
        for (uint256 i; i < n; ++i) {
            result[i] = row.value[start + i];
        }
        return result;
    }

    function readU64(bytes memory b, uint256 at) internal pure returns (uint64 x) {
        if (at > b.length || b.length - at < 8) revert InvalidEncoding();
        for (uint256 i; i < 8; ++i) {
            x |= uint64(uint8(b[at + i])) << (8 * i);
        }
    }

    function readAddress(bytes memory b, uint256 at) internal pure returns (bytes32 v) {
        if (at > b.length || b.length - at < 32) revert InvalidEncoding();
        assembly { v := mload(add(add(b, 32), at)) }
    }

    function take(Cursor memory c, uint256 n) internal pure returns (bytes memory b) {
        if (c.at > c.end || n > c.end - c.at) revert InvalidEncoding();
        b = new bytes(n);
        for (uint256 i; i < n; ++i) {
            b[i] = c.data[c.at + i];
        }
        c.at += n;
    }

    function uleb(Cursor memory c) internal pure returns (uint256 v) {
        uint256 shift;
        while (true) {
            if (c.at >= c.end || shift > 28) revert InvalidEncoding();
            uint8 x = uint8(c.data[c.at++]);
            if (shift == 28 && (x & 0xf0) != 0) revert InvalidEncoding();
            v |= uint256(x & 0x7f) << shift;
            if ((x & 0x80) == 0) {
                if (shift != 0 && x == 0) revert InvalidEncoding();
                return v;
            }
            shift += 7;
        }
    }

    function identifier(Cursor memory c) internal pure returns (bytes memory id) {
        id = take(c, uleb(c));
        if (id.length == 0) revert InvalidEncoding();
        for (uint256 i; i < id.length; ++i) {
            uint8 ch = uint8(id[i]);
            bool letter = (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || ch == 95;
            if (!letter && (i == 0 || ch < 48 || ch > 57)) revert InvalidEncoding();
        }
    }

    function compare(bytes memory a, bytes memory b) internal pure returns (int256) {
        uint256 n = a.length < b.length ? a.length : b.length;
        for (uint256 i; i < n; ++i) {
            if (a[i] < b[i]) return -1;
            if (a[i] > b[i]) return 1;
        }
        if (a.length < b.length) return -1;
        if (a.length > b.length) return 1;
        return 0;
    }

    function group(bytes memory raw) internal pure returns (Members memory m) {
        Cursor memory c = Cursor(raw, 0, raw.length);
        uint256 n = uleb(c);
        bytes memory previous;
        for (uint256 i; i < n; ++i) {
            uint256 start = c.at;
            Tag memory t;
            t.addr = readAddress(c.data, c.at);
            c.at += 32;
            t.module = identifier(c);
            t.name = identifier(c);
            // Generic group members need a complete TypeTag parser.
            if (uleb(c) != 0) revert UnsupportedState();
            uint256 end = c.at;
            c.at = start;
            bytes memory serializedTag = take(c, end - start);
            if (i != 0 && compare(previous, serializedTag) >= 0) revert InvalidEncoding();
            previous = serializedTag;
            bytes memory value = take(c, uleb(c));
            if (
                t.addr == ONE && keccak256(t.module) == keccak256("object")
                    && keccak256(t.name) == keccak256("ObjectCore")
            ) {
                m.hasObjectCore = true;
                m.objectCore = value;
            }
            if (
                t.addr == ONE && keccak256(t.module) == keccak256("coin")
                    && keccak256(t.name) == keccak256("PairedCoinType")
            ) {
                m.hasPaired = true;
                m.paired = value;
            }
            if (t.addr == ONE && keccak256(t.module) == keccak256("fungible_asset")) {
                bytes32 name = keccak256(t.name);
                if (name == keccak256("FungibleStore")) {
                    m.hasStore = true;
                    m.store = value;
                } else if (name == keccak256("ConcurrentFungibleBalance")) {
                    m.hasConcurrent = true;
                } else if (name == keccak256("DispatchFunctionStore")) {
                    m.hasDispatch = true;
                } else if (name == keccak256("Metadata")) {
                    m.hasMetadata = true;
                    m.metadata = value;
                }
            }
        }
        if (c.at != c.end) revert InvalidEncoding();
    }

    function checkObjectCore(bytes memory raw) internal pure {
        if (raw.length != 89 || uint8(raw[40]) > 1) revert InvalidEncoding();
    }

    function checkMetadata(Members memory m) internal pure {
        if (!m.hasObjectCore || !m.hasPaired || !m.hasMetadata || m.hasDispatch) revert UnsupportedState();
        checkObjectCore(m.objectCore);
        if (keccak256(m.paired) != keccak256(abi.encodePacked(ONE, hex"0874616f5f636f696e0754616f436f696e"))) {
            revert UnsupportedState();
        }
        // Historical #222 parent candidate only. The new genesis must independently match.
        if (keccak256(m.metadata) != keccak256(hex"0854616f20436f696e0354414f090000")) {
            revert UnsupportedState();
        }
    }

    function legacyBalance(bytes memory raw) internal pure returns (uint64) {
        // coin u64, frozen bool, two EventHandles (counter u64 + GUID u64 + address).
        if (raw.length != 105 || uint8(raw[8]) > 1) revert InvalidEncoding();
        return readU64(raw, 0);
    }

    function primaryBalance(Members memory m) internal pure returns (uint64) {
        if (m.store.length != 41 || readAddress(m.store, 0) != METADATA || uint8(m.store[40]) > 1) {
            revert UnsupportedState();
        }
        return readU64(m.store, 32);
    }

    function resolve(bytes32 root, bytes32 owner, Witness memory w) internal view returns (uint64) {
        bytes memory legacy = data(root, coinStoreKey(owner), w.legacy);
        uint64 old = w.legacy.exists ? legacyBalance(legacy) : 0;
        bytes memory conversion = data(root, conversionKey(), w.conversion);
        // Only the pinned paired deployment is supported; absence fails closed.
        if (!w.conversion.exists || conversion.length != 32) revert UnsupportedState();
        bytes memory mappingValue = data(root, mappingKey(readAddress(conversion, 0)), w.pairing);
        if (!w.pairing.exists || mappingValue.length != 32 || readAddress(mappingValue, 0) != METADATA) {
            revert UnsupportedState();
        }
        bytes memory metadata = data(root, objectGroupKey(METADATA), w.metadata);
        if (!w.metadata.exists) revert UnsupportedState();
        Members memory mm = group(metadata);
        checkMetadata(mm);
        bytes32 object = JMT.sha3(abi.encodePacked(owner, METADATA, hex"fc"));
        bytes memory primary = data(root, objectGroupKey(object), w.primary);
        if (!w.primary.exists) return old;
        Members memory pm = group(primary);
        if (pm.hasConcurrent) revert UnsupportedState();
        if (!pm.hasStore) return old;
        if (!pm.hasObjectCore) revert UnsupportedState();
        checkObjectCore(pm.objectCore);
        if (readAddress(pm.objectCore, 8) != owner) revert UnsupportedState();
        return old + primaryBalance(pm);
    }
}
