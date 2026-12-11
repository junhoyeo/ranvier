// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {V3Aggregate as A} from "tao-proof/src/V3Aggregate.sol";
import {V3Transition as V} from "tao-proof/src/V3Transition.sol";

/// @notice Canonical, stateless codec boundary for aggregate admission.
/// @dev A vault pins both this deployment address and its runtime-code hash.
/// The helper deliberately performs no proof verification and has no mutable
/// state: it only turns the exact child calldata into the canonical aggregate
/// statement and the ordered child digests used for per-height head events.
interface IAggregateComposerV3 {
    function compose(uint32[8] calldata childVk, V.Transition[] calldata children)
        external
        view
        returns (A.AggregateTransition memory aggregate, bytes memory aggregateValues, bytes32[] memory childDigests);
}

/// @notice Externally deployed implementation of the canonical v3 aggregate
/// codec.  Keeping it separate prevents every custody vault from carrying the
/// large pure codec in its runtime and constructor bytecode.
contract AggregateComposerV3 is IAggregateComposerV3 {
    function compose(uint32[8] calldata childVk, V.Transition[] calldata children)
        external
        pure
        override
        returns (A.AggregateTransition memory aggregate, bytes memory aggregateValues, bytes32[] memory childDigests)
    {
        uint32[8] memory pinnedChildVk = childVk;
        V.Transition[] memory copied = children;
        aggregate = A.compose(pinnedChildVk, copied);
        aggregateValues = A.encode(aggregate);

        uint256 length = copied.length;
        childDigests = new bytes32[](length);
        for (uint256 index; index < length; ++index) {
            childDigests[index] = V.digest(copied[index]);
        }
    }
}
