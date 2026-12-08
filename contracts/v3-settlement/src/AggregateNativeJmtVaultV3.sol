// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {AggregateAdmissionV3} from "./AggregateAdmissionV3.sol";
import {AggregateNativeAtomicVaultV3} from "./AggregateNativeAtomicVaultV3.sol";
import {TaoExitProfileV3, IAggregateV3EscapeProfile} from "./TaoExitProfileV3.sol";
import {TaoExitResolverV3, ITaoExitResolverV3} from "./TaoExitResolverV3.sol";
import {ExitPolicyV3} from "./ExitPolicyV3.sol";

/// @notice Concrete aggregate v3 vault with the direct JMT exit resolver.
/// @dev This is not the old abstract direct-child prototype.  Its only head
/// admission entry point is `submitAggregateV3`; escape calls resolve actual
/// authenticated JMT rows through `TaoExitBalance` and `ExitRecipient`.
/// Target-native payout/proof qualification remains a deployment gate.
contract AggregateNativeJmtVaultV3 is AggregateNativeAtomicVaultV3, IAggregateV3EscapeProfile {
    /// Immutable profile identity the generic aggregate guest must enforce.
    bytes32 public immutable escapeProfileHash;
    /// Deployed in this constructor, then checked on every direct escape.
    ITaoExitResolverV3 public immutable EXIT_RESOLVER;
    bytes32 public immutable exitResolverCodehash;
    uint32 public immutable MAX_EXIT_CALLDATA;

    constructor(
        AggregateAdmissionV3.QueueConfig memory c,
        uint256 k,
        uint256 maxAge,
        uint256 grace,
        uint256 maxEnvelope,
        bytes32 root,
        uint64 version,
        bytes32 fullSpecSha,
        bytes memory policyBytes,
        address verifier_,
        bytes32 verifierHash,
        bytes32 aggregateVkey_,
        uint32[8] memory childVk_,
        address composer_,
        bytes32 composerHash,
        uint64 minDepositRao,
        uint64 edReserve
    )
        payable
        AggregateNativeAtomicVaultV3(
            c,
            k,
            maxAge,
            grace,
            maxEnvelope,
            root,
            version,
            fullSpecSha,
            policyBytes,
            verifier_,
            verifierHash,
            aggregateVkey_,
            childVk_,
            composer_,
            composerHash,
            minDepositRao,
            edReserve
        )
    {
        bytes32 profile = TaoExitProfileV3.profileHash(root, version, fullSpecSha, exitPolicyHash);
        escapeProfileHash = profile;
        TaoExitResolverV3 resolver = new TaoExitResolverV3(profile, policyBytes);
        EXIT_RESOLVER = resolver;
        exitResolverCodehash = address(resolver).codehash;
        ExitPolicyV3.Limits memory policy = ExitPolicyV3.parse(policyBytes);
        MAX_EXIT_CALLDATA = uint32(policy.maxCalldata);
    }

    function escapeLayoutId() external pure returns (bytes32) {
        return TaoExitProfileV3.LAYOUT_ID;
    }

    /// @dev `claimEscape` reaches this hook only after `escaped` freezes the
    /// accepted root/version.  The profile commitment is derived from the
    /// constructor pins, while each accepted aggregate child bound the same
    /// full-spec/policy commitment in proof public values.  Canonical outer
    /// calldata is checked here; the resolver separately checks the nested
    /// six-opening ABI before it decodes state proofs.
    function _resolveExit(bytes32 root, uint64 version, bytes32 account, bytes calldata witness)
        internal
        view
        override
        returns (bytes32 recipient, uint64 amount)
    {
        if (msg.data.length > MAX_EXIT_CALLDATA) revert Invalid();
        uint256 dataOffset;
        assembly ("memory-safe") {
            dataOffset := witness.offset
        }
        uint256 padded = (witness.length + 31) & ~uint256(31);
        if (
            !escaped || root != frozenRoot || version != frozenVersion || root != acceptedRoot
                || version != acceptedVersion
                || escapeProfileHash
                    != TaoExitProfileV3.profileHash(genesisRoot, genesisVersion, fullSpecSha3, exitPolicyHash)
                || dataOffset != 100 || msg.data.length != 100 + padded
                || address(EXIT_RESOLVER).code.length == 0 || address(EXIT_RESOLVER).codehash != exitResolverCodehash
                || EXIT_RESOLVER.profileHash() != escapeProfileHash
        ) revert Invalid();
        for (uint256 index = dataOffset + witness.length; index < msg.data.length; ++index) {
            if (msg.data[index] != 0) revert Invalid();
        }
        return EXIT_RESOLVER.resolve(root, account, witness);
    }
}
