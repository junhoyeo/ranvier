// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

/// Value-free encoding only; roots and commitments are opaque inputs.
library DraftV2 {
    struct Prefix {
        uint64 count;
        bytes32 digest;
    }

    struct BatchPublicationV2 {
        bytes32 instance;
        bytes32 predecessor;
        uint64 epoch;
        uint8 mode;
        uint64 l1Height;
        uint64 l1TimestampSecs;
        Prefix start;
        uint64 end;
        Prefix visibleTail;
        bytes32 orderedInputs;
        bytes32 policy;
    }

    struct Boundary {
        uint64 nativeVersion;
        bytes32 stateRoot;
        Prefix deposits;
        uint128 depositedPrefixAmount;
        Prefix forced;
        bytes32 mergedPrefix;
        uint128 supply;
        uint128[4] issued;
    }

    struct Statement {
        bytes32 instance;
        bytes32 asset;
        bytes32 predecessor;
        uint64 height;
        uint64 epoch;
        uint8 mode;
        Boundary oldState;
        Boundary newState;
        bytes32 publicationRecord;
        bytes32 orderedInputs;
        bytes32 context;
        bytes32 effects;
        uint64 outboxCount;
        bytes32 outboxRoot;
        uint128[4] outboxAmounts;
        bytes32 exitEntitlements;
    }
    enum Kind {
        Withdrawal,
        Refund,
        Provider,
        Burn
    }

    struct Leaf {
        bytes32 instance;
        bytes32 asset;
        uint64 epoch;
        uint64 height;
        uint64 index;
        bytes32 intent;
        Kind kind;
        uint64 amount;
        bytes32 beneficiary;
    }

    function amounts(uint128[4] memory a) private pure returns (bytes memory) {
        return abi.encodePacked(a[0], a[1], a[2], a[3]);
    }

    function boundary(Boundary memory b) private pure returns (bytes memory) {
        return abi.encodePacked(
            b.nativeVersion,
            b.stateRoot,
            b.deposits.count,
            b.deposits.digest,
            b.depositedPrefixAmount,
            b.forced.count,
            b.forced.digest,
            b.mergedPrefix,
            b.supply,
            amounts(b.issued)
        );
    }

    function encodePublication(BatchPublicationV2 memory p) internal pure returns (bytes memory) {
        return bytes.concat(
            abi.encodePacked(
                "ranvier/qualification/batch-publication/v2",
                bytes1(0),
                p.instance,
                p.predecessor,
                p.epoch,
                p.mode,
                p.l1Height,
                p.l1TimestampSecs
            ),
            abi.encodePacked(
                p.start.count,
                p.start.digest,
                p.end,
                p.visibleTail.count,
                p.visibleTail.digest,
                p.orderedInputs,
                p.policy
            )
        );
    }

    function encode(Statement memory s) internal pure returns (bytes memory) {
        return bytes.concat(
            abi.encodePacked(
                "ranvier/qualification/statement/v2",
                bytes1(0),
                s.instance,
                s.asset,
                s.predecessor,
                s.height,
                s.epoch,
                s.mode
            ),
            boundary(s.oldState),
            boundary(s.newState),
            abi.encodePacked(
                s.publicationRecord,
                s.orderedInputs,
                s.context,
                s.effects,
                s.outboxCount,
                s.outboxRoot,
                amounts(s.outboxAmounts),
                s.exitEntitlements
            )
        );
    }
    error InvalidLeaf();

    function encodeLeaf(Leaf memory l) internal pure returns (bytes memory) {
        if (l.amount == 0 || (l.kind == Kind.Burn) != (l.beneficiary == bytes32(0))) revert InvalidLeaf();
        return abi.encodePacked(
            "ranvier/qualification/leaf/v2",
            bytes1(0),
            l.instance,
            l.asset,
            l.epoch,
            l.height,
            l.index,
            l.intent,
            uint8(l.kind),
            l.amount,
            l.beneficiary
        );
    }
}
