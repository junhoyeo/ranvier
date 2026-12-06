// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {NativeAtomicVaultV3} from "./NativeAtomicVaultV3.sol";
import {AptosSparseMerkle as JMT} from "../../../aptos-jmt/src/AptosSparseMerkle.sol";
import {TaoExitBalance} from "../../../aptos-jmt/src/TaoExitBalance.sol";
import {ExitRecipient} from "../../../aptos-jmt/src/ExitRecipient.sol";

/// Draft composition only. This abstract adapter cannot establish that its
/// genesis and execution spec enforce the profile the resolver requires.
/// No derived deployable vault is supplied. Never fund this draft.
abstract contract JmtEscapeAdapterV3 is NativeAtomicVaultV3 {
    /// A final integration must authenticate actual genesis/spec/profile and
    /// module identities; merely overriding this hook is not qualification.
    function _assertPinnedEscapeProfile(bytes32 root, uint64 version) internal view virtual;

    /// Witness is ABI encoding of (TaoExitBalance.Witness, persisted recipient
    /// StateValue BCS, JMT.Proof). Neither amount nor recipient is caller authority.
    function _resolveExit(bytes32 root, uint64 version, bytes32 account, bytes calldata witness)
        internal view override returns (bytes32 recipient, uint64 amount)
    {
        _assertPinnedEscapeProfile(root, version);
        (TaoExitBalance.Witness memory balance, bytes memory persisted, JMT.Proof memory recipientProof) =
            abi.decode(witness, (TaoExitBalance.Witness, bytes, JMT.Proof));
        amount = TaoExitBalance.resolve(root, account, balance);
        recipient = ExitRecipient.prove(root, account, persisted, recipientProof);
    }
}
