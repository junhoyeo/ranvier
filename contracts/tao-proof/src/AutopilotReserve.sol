// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

/// @notice Minimal ERC-20 surface for strictly local Anvil test assets.
interface IAutopilotReserveToken {
    function balanceOf(address account) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @notice Immutable execution-lifecycle surface required for reserve exits.
interface IAutopilotFrozenExecution {
    function owner() external view returns (address);
    function frozen() external view returns (bool);
    function operator() external view returns (address);
    function usdc() external view returns (uint64);
    function btc() external view returns (uint64);
}

/// @notice Anvil-only test-token escrow for one fixed Autopilot profile.
/// @dev This is not a public pool: it accepts exactly 20,000 tUSDC and 0.06
/// tBTC from its immutable owner plus a one-time tBTC maker fill. Withdrawals
/// are enabled only after that immutable execution ledger is permanently frozen.
contract AutopilotReserve {
    uint256 public constant OWNER_USDC_DEPOSIT = 20_000_000_000;
    uint256 public constant OWNER_BTC_DEPOSIT = 6_000_000;

    address public immutable owner;
    address public immutable maker;
    address public immutable execution;
    IAutopilotReserveToken public immutable usdc;
    IAutopilotReserveToken public immutable btc;
    uint256 public immutable makerBtcLiquidity;

    bool public ownerFunded;
    bool public makerFunded;
    bool public ownerExited;
    bool public makerExited;
    bool public ownerCancelled;
    bool public makerCancelled;
    uint256 public ownerUsdcClaim;
    uint256 public ownerBtcClaim;
    uint256 public makerUsdcClaim;
    uint256 public makerBtcClaim;

    event OwnerFunded(address indexed owner);
    event MakerFunded(address indexed maker, uint256 btcLiquidity);
    event OwnerExited(address indexed owner, uint256 usdcAmount, uint256 btcAmount);
    event MakerExited(address indexed maker, uint256 usdcAmount, uint256 btcAmount);
    event OwnerCancelled(address indexed owner);
    event MakerCancelled(address indexed maker);

    error InvalidReserve();
    error Unauthorized();
    error AlreadyFunded();
    error NotFunded();
    error NotFrozen();
    error AlreadyExited();
    error TransferFailed();

    constructor(address execution_, address usdc_, address btc_, address maker_, uint256 makerBtcLiquidity_) {
        if (
            block.chainid != 31337 || execution_.code.length == 0 || usdc_.code.length == 0 || btc_.code.length == 0
                || usdc_ == btc_ || maker_ == address(0) || makerBtcLiquidity_ == 0
        ) revert InvalidReserve();
        address executionOwner;
        try IAutopilotFrozenExecution(execution_).owner() returns (address value) {
            executionOwner = value;
        } catch {
            revert InvalidReserve();
        }
        if (executionOwner == address(0)) revert InvalidReserve();
        owner = executionOwner;
        maker = maker_;
        execution = execution_;
        usdc = IAutopilotReserveToken(usdc_);
        btc = IAutopilotReserveToken(btc_);
        makerBtcLiquidity = makerBtcLiquidity_;
    }

    /// @notice Pulls the exact fixed owner deposit; all-or-nothing balance deltas.
    function fundOwner() external {
        if (msg.sender != owner) revert Unauthorized();
        if (ownerFunded || ownerCancelled) revert AlreadyFunded();
        if (IAutopilotFrozenExecution(execution).frozen()) revert NotFrozen();
        _pull(usdc, owner, OWNER_USDC_DEPOSIT);
        _pull(btc, owner, OWNER_BTC_DEPOSIT);
        ownerFunded = true;
        emit OwnerFunded(owner);
    }

    /// @notice Pulls the profile's exact maker tBTC liquidity once.
    function fundMaker() external {
        if (msg.sender != maker) revert Unauthorized();
        if (makerFunded || makerCancelled) revert AlreadyFunded();
        if (IAutopilotFrozenExecution(execution).frozen()) revert NotFrozen();
        _pull(btc, maker, makerBtcLiquidity);
        makerFunded = true;
        emit MakerFunded(maker, makerBtcLiquidity);
    }

    /// @notice Returns the frozen execution ledger's actual owner balances.
    /// @dev Claims are snapshotted once; unsolicited token donations do not
    /// change a previously fixed payout and exit order does not matter.
    function exitOwner() external {
        if (msg.sender != owner) revert Unauthorized();
        if (ownerExited) revert AlreadyExited();
        _snapshotClaims();
        ownerExited = true;
        _push(usdc, owner, ownerUsdcClaim);
        _push(btc, owner, ownerBtcClaim);
        emit OwnerExited(owner, ownerUsdcClaim, ownerBtcClaim);
    }

    /// @notice Returns both exact residual assets to the immutable maker.
    function exitMaker() external {
        if (msg.sender != maker) revert Unauthorized();
        if (makerExited) revert AlreadyExited();
        _snapshotClaims();
        makerExited = true;
        _push(usdc, maker, makerUsdcClaim);
        _push(btc, maker, makerBtcClaim);
        emit MakerExited(maker, makerUsdcClaim, makerBtcClaim);
    }

    /// @notice Called by a bound execution ledger before every settlement.
    function readyForSettlement(uint64 nextOwnerUsdc, uint64 nextOwnerBtc) external view returns (bool) {
        if (
            msg.sender != execution || !ownerFunded || !makerFunded || ownerExited || makerExited || ownerCancelled
                || makerCancelled
        ) return false;
        return usdc.balanceOf(address(this)) >= nextOwnerUsdc && btc.balanceOf(address(this)) >= nextOwnerBtc;
    }

    /// @notice Lets the maker recover its exact unmatched test liquidity without
    /// relying on an absent owner. No settlement can pass without both legs.
    function cancelUnmatchedMaker() external {
        if (msg.sender != maker) revert Unauthorized();
        if (!makerFunded || ownerFunded || makerExited || makerCancelled) revert NotFunded();
        makerCancelled = true;
        makerFunded = false;
        _push(btc, maker, makerBtcLiquidity);
        emit MakerCancelled(maker);
    }

    /// @notice Lets the owner recover an unmatched fixed deposit after closing
    /// the immutable execution ledger; no new reserve funding is then allowed.
    function cancelUnmatchedOwner() external {
        if (msg.sender != owner) revert Unauthorized();
        if (!ownerFunded || makerFunded || ownerExited || ownerCancelled) revert NotFunded();
        if (!IAutopilotFrozenExecution(execution).frozen()) revert NotFrozen();
        ownerCancelled = true;
        ownerFunded = false;
        _push(usdc, owner, OWNER_USDC_DEPOSIT);
        _push(btc, owner, OWNER_BTC_DEPOSIT);
        emit OwnerCancelled(owner);
    }

    function _snapshotClaims() private {
        if (!ownerFunded || !makerFunded) revert NotFunded();
        if (!IAutopilotFrozenExecution(execution).frozen()) revert NotFrozen();
        if (ownerUsdcClaim != 0 || ownerBtcClaim != 0 || makerUsdcClaim != 0 || makerBtcClaim != 0) return;
        uint256 ownerUsdc = IAutopilotFrozenExecution(execution).usdc();
        uint256 ownerBtc = IAutopilotFrozenExecution(execution).btc();
        uint256 totalUsdc = usdc.balanceOf(address(this));
        uint256 totalBtc = btc.balanceOf(address(this));
        if (totalUsdc < ownerUsdc || totalBtc < ownerBtc) revert InvalidReserve();
        ownerUsdcClaim = ownerUsdc;
        ownerBtcClaim = ownerBtc;
        makerUsdcClaim = totalUsdc - ownerUsdc;
        makerBtcClaim = totalBtc - ownerBtc;
    }

    function _pull(IAutopilotReserveToken token, address from, uint256 amount) private {
        uint256 reserveBefore = token.balanceOf(address(this));
        uint256 fromBefore = token.balanceOf(from);
        if (
            !token.transferFrom(from, address(this), amount) || token.balanceOf(address(this)) != reserveBefore + amount
                || token.balanceOf(from) != fromBefore - amount
        ) {
            revert TransferFailed();
        }
    }

    function _push(IAutopilotReserveToken token, address to, uint256 amount) private {
        uint256 reserveBefore = token.balanceOf(address(this));
        uint256 toBefore = token.balanceOf(to);
        if (
            !token.transfer(to, amount) || token.balanceOf(address(this)) != reserveBefore - amount
                || token.balanceOf(to) != toBefore + amount
        ) revert TransferFailed();
    }
}
