// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

/// @notice Stable identity for the narrow direct-JMT exit layout.
/// @dev This library deliberately does not try to parse the full execution
/// spec on EVM.  The aggregate guest must authenticate a profile carrying this
/// layout identity before it proves any accepted root.  L1 binds that guest via
/// `executionSpecHash`, the aggregate proof key, and this immutable profile
/// commitment; direct JMT resolution then uses only the layout below.
library TaoExitProfileV3 {
    /// The resolver accepts exactly:
    /// - `CoinStore<TaoCoin>` plus the paired primary inline FungibleStore;
    /// - the fixed CoinConversionMap and TaoCoin metadata object group;
    /// - no DispatchFunctionStore or ConcurrentFungibleBalance;
    /// - a 32-byte `0xa11ce::exit_recipient::ExitRecipient` value; and
    /// - the canonical six-opening witness ABI bounded by ExitPolicyV3.
    ///
    /// This tag is not an assertion that arbitrary roots have that layout.
    /// The guest/profile prerequisite is published with the vault ABI.
    bytes32 internal constant LAYOUT_ID = keccak256("ranvier/v3/tao-exit-layout/v1");

    function profileHash(bytes32 root, uint64 version, bytes32 fullSpecSha3, bytes32 exitPolicyHash)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(
                "ranvier/v3/tao-exit-profile/v1",
                bytes1(0),
                LAYOUT_ID,
                root,
                version,
                fullSpecSha3,
                exitPolicyHash
            )
        );
    }
}

/// @notice Guest/genesis integration surface published by the concrete vault.
/// @dev A generic guest must pin `escapeProfileHash` as the profile identity,
/// enforce the `TaoExitProfileV3.LAYOUT_ID` prerequisites before producing a
/// transition, and bind its same full-spec/policy commitment into each child.
interface IAggregateV3EscapeProfile {
    function escapeProfileHash() external view returns (bytes32);
    function escapeLayoutId() external pure returns (bytes32);
}
