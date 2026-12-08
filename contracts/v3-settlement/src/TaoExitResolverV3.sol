// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {AptosSparseMerkle as JMT} from "aptos-jmt/src/AptosSparseMerkle.sol";
import {TaoExitBalance} from "aptos-jmt/src/TaoExitBalance.sol";
import {ExitRecipient} from "aptos-jmt/src/ExitRecipient.sol";
import {WitnessBoundsV3} from "./WitnessBoundsV3.sol";
import {ExitPolicyV3} from "./ExitPolicyV3.sol";

/// @notice Interface to the immutable direct-JMT resolver deployed by a v3
/// aggregate vault.  The resolver is real code, not a caller-supplied mock.
interface ITaoExitResolverV3 {
    function profileHash() external view returns (bytes32);
    function resolve(bytes32 root, bytes32 account, bytes calldata witness)
        external
        view
        returns (bytes32 recipient, uint64 amount);
}

/// @notice Concrete six-opening Tao exit resolver.
/// @dev It verifies the narrow `TaoExitBalance` and `ExitRecipient` paths
/// under the root selected by its caller.  The aggregate vault fixes that root
/// to its frozen accepted state and pins this resolver's codehash/address.
/// This contract does not transfer funds and cannot select a recipient.
contract TaoExitResolverV3 is ITaoExitResolverV3 {
    bytes32 public immutable profileHash;
    uint16 public immutable MAX_EXIT_ROWS;
    uint16 public immutable MAX_EXIT_SIBLINGS;
    uint16 public immutable MAX_EXIT_VALUE_BYTES;

    error Invalid();

    constructor(bytes32 profileHash_, bytes memory policyBytes) {
        if (profileHash_ == bytes32(0)) revert Invalid();
        ExitPolicyV3.Limits memory policy = ExitPolicyV3.parse(policyBytes);
        profileHash = profileHash_;
        MAX_EXIT_ROWS = uint16(policy.maxRows);
        MAX_EXIT_SIBLINGS = uint16(policy.maxSiblings);
        MAX_EXIT_VALUE_BYTES = uint16(policy.maxValue);
    }

    function resolve(bytes32 root, bytes32 account, bytes calldata witness)
        external
        view
        returns (bytes32 recipient, uint64 amount)
    {
        if (root == bytes32(0) || account == bytes32(0)) revert Invalid();
        WitnessBoundsV3.check(witness, MAX_EXIT_ROWS, MAX_EXIT_VALUE_BYTES, MAX_EXIT_SIBLINGS);
        (TaoExitBalance.Witness memory balance, bytes memory persisted, JMT.Proof memory recipientProof) =
            abi.decode(witness, (TaoExitBalance.Witness, bytes, JMT.Proof));
        amount = TaoExitBalance.resolve(root, account, balance);
        recipient = ExitRecipient.prove(root, account, persisted, recipientProof);
    }
}
