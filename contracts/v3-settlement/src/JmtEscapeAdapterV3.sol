// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {NativeAtomicVaultV3} from "./NativeAtomicVaultV3.sol";
import {AptosSparseMerkle as JMT} from "aptos-jmt/src/AptosSparseMerkle.sol";
import {TaoExitBalance} from "aptos-jmt/src/TaoExitBalance.sol";
import {ExitRecipient} from "aptos-jmt/src/ExitRecipient.sol";
import {WitnessBoundsV3} from "./WitnessBoundsV3.sol";
import {ExitPolicyV3} from "./ExitPolicyV3.sol";

/// Draft composition only. This abstract adapter cannot establish that its
/// genesis and execution spec enforce the profile the resolver requires.
/// No derived deployable vault is supplied. Never fund this draft.
abstract contract JmtEscapeAdapterV3 is NativeAtomicVaultV3 {
    bytes32 public immutable EXIT_POLICY_HASH;
    uint32 public immutable MAX_EXIT_CALLDATA;
    uint16 public immutable MAX_EXIT_ROWS;
    uint16 public immutable MAX_EXIT_SIBLINGS;
    uint16 public immutable MAX_EXIT_VALUE_BYTES;

    /// Parsing alone does not bind policy bytes to the authenticated spec.
    /// This adapter remains abstract until that binding is designed and verified.
    constructor(bytes memory policyBytes) {
        ExitPolicyV3.Limits memory p = ExitPolicyV3.parse(policyBytes);
        EXIT_POLICY_HASH = ExitPolicyV3.policyHash(policyBytes);
        if (EXIT_POLICY_HASH != exitPolicyHash) revert Invalid();
        MAX_EXIT_CALLDATA = uint32(p.maxCalldata);
        MAX_EXIT_ROWS = uint16(p.maxRows);
        MAX_EXIT_SIBLINGS = uint16(p.maxSiblings);
        MAX_EXIT_VALUE_BYTES = uint16(p.maxValue);
    }

    /// A final integration must authenticate actual genesis/spec/profile and
    /// module identities; merely overriding this hook is not qualification.
    function _assertPinnedEscapeProfile(bytes32 root, uint64 version) internal view virtual;

    /// Witness is ABI encoding of (TaoExitBalance.Witness, persisted recipient
    /// StateValue BCS, JMT.Proof). Neither amount nor recipient is caller authority.
    function _resolveExit(bytes32 root, uint64 version, bytes32 account, bytes calldata witness)
        internal view override returns (bytes32 recipient, uint64 amount)
    {
        if (msg.data.length > MAX_EXIT_CALLDATA) revert Invalid();
        uint256 dataOffset;
        assembly ("memory-safe") { dataOffset := witness.offset }
        uint256 padded = (witness.length + 31) & ~uint256(31);
        if (dataOffset != 100 || msg.data.length != 100 + padded) revert Invalid();
        for (uint256 i = dataOffset + witness.length; i < msg.data.length; ++i) {
            if (msg.data[i] != 0) revert Invalid();
        }
        WitnessBoundsV3.check(witness, MAX_EXIT_ROWS, MAX_EXIT_VALUE_BYTES, MAX_EXIT_SIBLINGS);
        _assertPinnedEscapeProfile(root, version);
        (TaoExitBalance.Witness memory balance, bytes memory persisted, JMT.Proof memory recipientProof) =
            abi.decode(witness, (TaoExitBalance.Witness, bytes, JMT.Proof));
        amount = TaoExitBalance.resolve(root, account, balance);
        recipient = ExitRecipient.prove(root, account, persisted, recipientProof);
    }
}
