// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

/// @notice Fixed-supply Anvil-only test token for the Autopilot reserve demo.
/// @dev `decimals=6` creates tUSDC (20,000 to owner). `decimals=8` creates
/// tBTC (0.06 to owner and 0.30 to maker). It has no mint/burn/admin paths.
contract AutopilotTestToken {
    string public name;
    string public symbol;
    uint8 public immutable decimals;
    uint256 public immutable totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    error InvalidToken();
    error InsufficientBalance();
    error InsufficientAllowance();

    constructor(address owner, address maker, uint8 decimals_) {
        if (block.chainid != 31337 || owner == address(0) || maker == address(0) || (decimals_ != 6 && decimals_ != 8))
        {
            revert InvalidToken();
        }
        decimals = decimals_;
        uint256 ownerAllocation;
        uint256 makerAllocation;
        if (decimals_ == 6) {
            name = "Ranvier Test USD Coin";
            symbol = "tUSDC";
            ownerAllocation = 20_000_000_000;
        } else {
            name = "Ranvier Test Bitcoin";
            symbol = "tBTC";
            ownerAllocation = 6_000_000;
            makerAllocation = 30_000_000;
        }
        totalSupply = ownerAllocation + makerAllocation;
        balanceOf[owner] = ownerAllocation;
        balanceOf[maker] = makerAllocation;
        emit Transfer(address(0), owner, ownerAllocation);
        if (makerAllocation != 0) emit Transfer(address(0), maker, makerAllocation);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 approved = allowance[from][msg.sender];
        if (approved < amount) revert InsufficientAllowance();
        if (approved != type(uint256).max) {
            allowance[from][msg.sender] = approved - amount;
            emit Approval(from, msg.sender, approved - amount);
        }
        _transfer(from, to, amount);
        return true;
    }

    function _transfer(address from, address to, uint256 amount) private {
        if (to == address(0) || balanceOf[from] < amount) revert InsufficientBalance();
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}
