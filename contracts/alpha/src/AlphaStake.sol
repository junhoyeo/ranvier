// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface IAddressMapping {
    function addressMapping(address account) external view returns (bytes32);
}

interface IStakingV2 {
    function getStake(bytes32 hotkey, bytes32 coldkey, uint256 netuid) external view returns (uint256);
    function getTotalAlphaStaked(bytes32 hotkey, uint256 netuid) external view returns (uint256);
    function getRejectLockedAlpha(bytes32 coldkey) external view returns (bool);
    function transferStakeFrom(
        address source,
        address destination,
        bytes32 hotkey,
        uint256 fromNetuid,
        uint256 toNetuid,
        uint256 amount
    ) external;
    function burnAlpha(bytes32 hotkey, uint256 amount, uint256 netuid) external;
}

/// @notice Position operations for a future proof-bound vault. No external entry points or accounting.
/// @dev The caller must bind the hotkey and live subnet incarnation to the vault. All amounts are
/// raw 9-decimal alpha units. Neither operation takes EVM value or accesses another subnet.
library AlphaStake {
    IStakingV2 internal constant STAKING = IStakingV2(address(0x0805));
    IAddressMapping internal constant MAPPING = IAddressMapping(address(0x080C));

    error InvalidPosition();
    error InvalidAmount();
    error LockedStakeNotRejected();
    error InsufficientPosition();
    error UnexpectedPositionChange();
    error NativeDispatchFailed(bytes details);

    // StakingV2 is a runtime precompile and can have zero EVM code. A high-level
    // call to a void Solidity interface would perform an inappropriate code-size check.
    function dispatch(bytes memory data) private {
        (bool ok, bytes memory result) = address(STAKING).call(data);
        if (!ok || result.length != 0) revert NativeDispatchFailed(result);
    }

    function checkAmount(uint16 netuid, uint64 amount) private pure {
        if (netuid == 0) revert InvalidPosition();
        // Native share-pool updates represent individual deltas as signed i64.
        // This also excludes the u64::MAX transfer-all sentinel.
        if (amount == 0 || amount > uint64(type(int64).max)) revert InvalidAmount();
    }

    /// Pull only from the current caller (who separately approved the vault on StakingV2).
    /// The integrating contract must enqueue a deposit/refund entitlement atomically on success.
    function pullExact(bytes32 hotkey, uint16 netuid, uint64 amount) internal {
        checkAmount(netuid, amount);
        bytes32 vault = MAPPING.addressMapping(address(this));
        bytes32 owner = MAPPING.addressMapping(msg.sender);
        if (vault == owner) revert InvalidPosition();
        if (!STAKING.getRejectLockedAlpha(vault)) revert LockedStakeNotRejected();

        uint256 beforeOwner = STAKING.getStake(hotkey, owner, netuid);
        uint256 beforeVault = STAKING.getStake(hotkey, vault, netuid);
        if (beforeOwner < amount) revert InsufficientPosition();
        dispatch(
            abi.encodeCall(IStakingV2.transferStakeFrom, (msg.sender, address(this), hotkey, netuid, netuid, amount))
        );
        if (
            STAKING.getStake(hotkey, owner, netuid) != beforeOwner - amount
                || STAKING.getStake(hotkey, vault, netuid) != beforeVault + amount
        ) revert UnexpectedPositionChange();
    }

    /// Burn from this contract's position, never from a user's allowance.
    /// Only a proven, unspent fee obligation may supply `amount`; this helper does not authorize one.
    function burnExact(bytes32 hotkey, uint16 netuid, uint64 amount) internal {
        checkAmount(netuid, amount);
        bytes32 vault = MAPPING.addressMapping(address(this));
        uint256 beforeVault = STAKING.getStake(hotkey, vault, netuid);
        uint256 beforePool = STAKING.getTotalAlphaStaked(hotkey, netuid);
        if (beforeVault < amount || beforePool < amount) revert InsufficientPosition();
        dispatch(abi.encodeCall(IStakingV2.burnAlpha, (hotkey, amount, netuid)));
        if (
            STAKING.getStake(hotkey, vault, netuid) != beforeVault - amount
                || STAKING.getTotalAlphaStaked(hotkey, netuid) != beforePool - amount
        ) revert UnexpectedPositionChange();
    }
}
