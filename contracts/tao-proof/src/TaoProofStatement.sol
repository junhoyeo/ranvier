// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

/// Canonical TAO payment-proof public values codec. The Rust module
/// `crates/ranvier-core/src/tao_statement.rs`, this library and the Python
/// generator `contracts/tao-proof/generate_vectors.py` must produce identical
/// bytes for identical values; the committed vectors pin that equality.
///
/// This library fixes bytes only. It has no proof, admission, custody, or
/// payout authority. Amounts are rao, integers are unsigned big endian, and no
/// preimage contains ABI padding, a length prefix, or text hex.
library TaoProofStatement {
    /// `ranvier/tao-proof/statement/v1` + NUL.
    bytes internal constant STATEMENT_DOMAIN = "ranvier/tao-proof/statement/v1";
    /// `ranvier/tao-obligation/leaf/v1` + NUL.
    bytes internal constant LEAF_DOMAIN = "ranvier/tao-obligation/leaf/v1";
    /// `ranvier/tao-obligation/node/v1` + NUL.
    bytes internal constant NODE_DOMAIN = "ranvier/tao-obligation/node/v1";
    /// `ranvier/tao-proof/tao-effects/v1` + NUL.
    bytes internal constant TAO_EFFECTS_DOMAIN = "ranvier/tao-proof/tao-effects/v1";
    /// `ranvier/proof-system/sp1-groth16/v6.0.0` + NUL.
    bytes internal constant SP1_GROTH16_V6_TAG = "ranvier/proof-system/sp1-groth16/v6.0.0";

    /// The root of an empty outbox, also the genesis head digest.
    bytes32 internal constant EMPTY_OUTBOX_ROOT = bytes32(0);

    /// Pinned proof-system identity: SHA-256 of the tag above.
    function sp1Groth16V6() internal pure returns (bytes32) {
        return sha256(bytes.concat(SP1_GROTH16_V6_TAG, bytes1(0)));
    }

    /// Reserve accounting boundary. The deposit prefix is the prefix of
    /// deposits **actually consumed** by the accepted history, not the visible
    /// queue tail: `depositsCount` consumed deposits, `depositsDigest` their
    /// prefix digest, and `depositsCumulative` the rao they carried, which is
    /// exactly the consumed amount. `supply` is the authoritative full TaoCoin
    /// supply across the Coin and fungible-asset branches at this boundary.
    /// The fee and escrow fields are cumulative inflow/outflow counters, not
    /// liquid balances: `feeAccountTransferred` is total rao transferred into
    /// the fee account inside represented supply (never a burn),
    /// `escrowDeposited` is total rao moved into refundable escrow,
    /// `escrowRefunded` is total rao refunded out of it, and liquid escrow is
    /// the difference. Issued counters are cumulative obligations, checked
    /// separately from new issuance.
    struct TaoBoundary {
        uint64 depositsCount;
        bytes32 depositsDigest;
        uint128 depositsCumulative;
        uint128 supply;
        uint128 issuedWithdrawals;
        uint128 issuedDepositRefunds;
        uint128 feeAccountTransferred;
        uint128 escrowDeposited;
        uint128 escrowRefunded;
    }

    /// Canonical proof public values. Every commitment field must be derived
    /// by the pinned guest, never echoed: `orderedInputs` is the SHA3-256
    /// batch-envelope digest (the native `batch_digest`), `outputs` is the
    /// SHA3-256 digest of the canonical BCS `Vec<TransactionOutput>` (the
    /// native `outputs_digest`), state roots are the 32 decoded bytes of the
    /// Aptos state commitment, and `postVersion = preVersion + keptCount`.
    /// `executionSpec` and `feePolicy` are the pinned instance identities for
    /// the execution spec and fee policy.
    struct Statement {
        bytes32 instance;
        bytes32 vkey;
        bytes32 proofSystem;
        bytes32 executionSpec;
        bytes32 feePolicy;
        bytes32 predecessor;
        uint64 height;
        uint64 epoch;
        uint8 mode;
        uint64 inputCount;
        uint64 keptCount;
        bytes32 orderedInputs;
        bytes32 outputs;
        bytes32 taoEffects;
        bytes32 alphaEffects;
        bytes32 preStateRoot;
        uint64 preVersion;
        bytes32 postStateRoot;
        uint64 postVersion;
        TaoBoundary oldState;
        TaoBoundary newState;
        uint64 outboxCount;
        bytes32 outboxRoot;
    }

    /// One TAO obligation. `beneficiary` is the native 32-byte identity: the
    /// proved withdrawal target for kind 0, the deposit's recorded refund
    /// account for kind 1. It is never caller chosen and never truncated.
    struct Obligation {
        bytes32 instance;
        uint64 epoch;
        uint64 height;
        uint64 index;
        bytes32 intent;
        uint8 kind; // 0 Withdrawal, 1 DepositRefund
        uint64 amount;
        bytes32 beneficiary;
    }

    error InvalidLeaf();

    function boundary(TaoBoundary memory b) internal pure returns (bytes memory) {
        return abi.encodePacked(
            b.depositsCount,
            b.depositsDigest,
            b.depositsCumulative,
            b.supply,
            b.issuedWithdrawals,
            b.issuedDepositRefunds,
            b.feeAccountTransferred,
            b.escrowDeposited,
            b.escrowRefunded
        );
    }

    function equal(TaoBoundary memory a, TaoBoundary memory b) internal pure returns (bool) {
        return a.depositsCount == b.depositsCount && a.depositsDigest == b.depositsDigest
            && a.depositsCumulative == b.depositsCumulative && a.supply == b.supply
            && a.issuedWithdrawals == b.issuedWithdrawals && a.issuedDepositRefunds == b.issuedDepositRefunds
            && a.feeAccountTransferred == b.feeAccountTransferred && a.escrowDeposited == b.escrowDeposited
            && a.escrowRefunded == b.escrowRefunded;
    }

    /// The exact statement bytes (808). These are the proof public values: the
    /// pinned verifier must accept a proof over exactly these bytes.
    function encode(Statement memory s) internal pure returns (bytes memory) {
        return bytes.concat(
            abi.encodePacked(STATEMENT_DOMAIN, bytes1(0)),
            identity(s),
            boundary(s.oldState),
            boundary(s.newState),
            abi.encodePacked(s.outboxCount, s.outboxRoot)
        );
    }

    function identity(Statement memory s) private pure returns (bytes memory) {
        return
            bytes.concat(
                heads(s), body(s), abi.encodePacked(s.preStateRoot, s.preVersion, s.postStateRoot, s.postVersion)
            );
    }

    function heads(Statement memory s) private pure returns (bytes memory) {
        return abi.encodePacked(
            s.instance, s.vkey, s.proofSystem, s.executionSpec, s.feePolicy, s.predecessor, s.height, s.epoch, s.mode
        );
    }

    function body(Statement memory s) private pure returns (bytes memory) {
        return abi.encodePacked(s.inputCount, s.keptCount, s.orderedInputs, s.outputs, s.taoEffects, s.alphaEffects);
    }

    /// The statement digest: the accepted head ID for the next height.
    function digest(Statement memory s) internal pure returns (bytes32) {
        return sha256(encode(s));
    }

    /// The Tao effect commitment, reconstructible from the canonical statement
    /// fields. The settlement wiring recomputes it and requires equality, so a
    /// guest that mis-derives its own effects cannot match.
    function taoEffects(Statement memory s) internal pure returns (bytes32) {
        return sha256(
            bytes.concat(
                abi.encodePacked(TAO_EFFECTS_DOMAIN, bytes1(0)),
                abi.encodePacked(s.instance, s.epoch, s.height),
                boundary(s.oldState),
                boundary(s.newState),
                abi.encodePacked(s.outboxCount, s.outboxRoot)
            )
        );
    }

    /// The exact obligation leaf bytes (160). Reverts on a leaf no outbox may
    /// contain: zero amount, unknown kind, or a missing beneficiary.
    function encodeLeaf(Obligation memory l) internal pure returns (bytes memory) {
        if (l.amount == 0 || l.beneficiary == bytes32(0) || l.kind > 1) {
            revert InvalidLeaf();
        }
        return bytes.concat(
            abi.encodePacked(LEAF_DOMAIN, bytes1(0)),
            abi.encodePacked(l.instance, l.epoch, l.height, l.index, l.intent, l.kind),
            abi.encodePacked(l.amount, l.beneficiary)
        );
    }

    function node(bytes32 left, bytes32 right) private pure returns (bytes32) {
        return sha256(bytes.concat(abi.encodePacked(NODE_DOMAIN, bytes1(0), left, right)));
    }

    /// Ordered binary outbox root: leaf `i` is the obligation at zero-based
    /// outbox index `i`; each level pairs adjacent nodes left to right; an odd
    /// trailing node is promoted unchanged, never duplicated. The leaf binds
    /// its own index, so it cannot be replayed at another position.
    function outboxRoot(Obligation[] memory leaves) internal pure returns (bytes32) {
        uint256 n = leaves.length;
        if (n == 0) {
            return EMPTY_OUTBOX_ROOT;
        }
        bytes32[] memory level = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            level[i] = sha256(encodeLeaf(leaves[i]));
        }
        while (n > 1) {
            uint256 pairs = n / 2;
            for (uint256 i; i < pairs; ++i) {
                level[i] = node(level[2 * i], level[2 * i + 1]);
            }
            if (n % 2 == 1) {
                level[pairs] = level[n - 1];
            }
            n = pairs + (n % 2);
        }
        return level[0];
    }

    /// Inclusion witness for one leaf: sibling digests bottom-up, only where
    /// the path has one (a promoted level contributes none).
    function siblingsOf(Obligation[] memory leaves, uint64 index) internal pure returns (bytes32[] memory) {
        uint256 n = leaves.length;
        require(n != 0 && index < n, "index out of range");
        bytes32[] memory level = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            level[i] = sha256(encodeLeaf(leaves[i]));
        }
        bytes32[] memory path = new bytes32[](64);
        uint256 used;
        uint256 position = index;
        while (n > 1) {
            if (position % 2 == 1) {
                path[used++] = level[position - 1];
            } else if (position + 1 < n) {
                path[used++] = level[position + 1];
            }
            uint256 pairs = n / 2;
            for (uint256 i; i < pairs; ++i) {
                level[i] = node(level[2 * i], level[2 * i + 1]);
            }
            if (n % 2 == 1) {
                level[pairs] = level[n - 1];
            }
            n = pairs + (n % 2);
            position /= 2;
        }
        bytes32[] memory siblings = new bytes32[](used);
        for (uint256 i; i < used; ++i) {
            siblings[i] = path[i];
        }
        return siblings;
    }

    /// Verify one leaf against an outbox root. `count` is the outbox count of
    /// the accepted statement that produced `root`. Fail-closed on wrong tree
    /// shape, wrong index, wrong leaf, or missing, extra, or reordered
    /// siblings.
    function verifyInclusion(bytes32 root, uint64 count, Obligation memory leaf, bytes32[] memory siblings)
        internal
        pure
        returns (bool)
    {
        if (count == 0 || leaf.index >= count) {
            return false;
        }
        bytes32 current = sha256(encodeLeaf(leaf));
        uint256 position = leaf.index;
        uint256 levelLen = count;
        uint256 used;
        while (levelLen > 1) {
            if (position % 2 == 1) {
                if (used >= siblings.length) {
                    return false;
                }
                current = node(siblings[used++], current);
            } else if (position + 1 < levelLen) {
                if (used >= siblings.length) {
                    return false;
                }
                current = node(current, siblings[used++]);
            }
            position /= 2;
            levelLen = (levelLen + 1) / 2;
        }
        return used == siblings.length && current == root;
    }

    /// Intent for a proven withdrawal: the instance and the canonical digest
    /// of the verified withdrawal request, in a domain disjoint from refunds.
    function withdrawalIntent(bytes32 instance, bytes32 request) internal pure returns (bytes32) {
        return sha256(bytes.concat("ranvier/tao-intent/withdrawal/v1", bytes1(0), instance, request));
    }

    /// Intent for a deposit refund: the instance and the exact deposit index.
    /// One deposit index yields exactly one refund intent per instance.
    function depositRefundIntent(bytes32 instance, uint64 depositIndex) internal pure returns (bytes32) {
        return sha256(abi.encodePacked("ranvier/tao-intent/deposit-refund/v1", bytes1(0), instance, depositIndex));
    }
}
