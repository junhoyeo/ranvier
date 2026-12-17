// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

/// @notice Interface deliberately limited to the immutable, lab-only receipt
/// registry. A receipt proves policy arithmetic; it does not prove Move VM
/// execution, public-chain custody, or backing of these test assets.
interface IAutopilotReceiptRegistry {
    function commitments(bytes32 evidenceDigest) external view returns (bytes32);
    function publisher() external view returns (address);
    function programKey() external view returns (bytes32);
}

/// @notice Anvil-only per-vault synthetic tUSDC/tBTC settlement ledger.
/// @dev There are no ERC-20 transfers, payables, or external route calls. The
/// operator records a genuine policy receipt in the pinned registry, then this
/// contract atomically applies that already-verified statement to local test
/// balances. A mandate's owner signature is authenticated off-chain before its
/// publisher/operator opens a fresh epoch; this ABI intentionally contains no
/// wallet owner or signature parameter.
contract AutopilotMarket {
    uint64 public constant USDC_BASE_UNITS = 1_000_000;
    uint64 public constant BTC_BASE_UNITS = 100_000_000;
    uint64 public constant REFERENCE_USDC_PER_BTC = 80_000;
    uint64 public constant MAX_SLIPPAGE_BPS = 500;

    // Fixed, generous local faucet reserves. They are synthetic and are never
    // minted, withdrawn, or backed by a real asset.
    uint64 private constant INITIAL_POOL_USDC = 1_000_000_000_000;
    uint64 private constant INITIAL_POOL_BTC = 100_000_000_000_000;

    address public immutable registry;
    address public immutable operator;
    bytes32 public immutable vaultId;
    bytes32 public immutable policyKey;

    uint64 public epoch;
    uint64 public usdc;
    uint64 public btc;
    uint64 public used;
    uint64 public actionNonce;
    uint64 public poolUsdc;
    uint64 public poolBtc;

    uint64 private _budget;
    uint64 private _cap;
    uint64 private _slippage;
    uint64 private _expiresAt;
    mapping(bytes32 => bool) public settled;

    event EpochOpened(uint64 indexed epoch, uint64 budget, uint64 cap, uint64 slippage, uint64 expiresAt);
    event Settled(bytes32 indexed evidenceDigest, uint64 indexed epoch, uint64 amountIn, uint64 amountOut);

    error InvalidMarket();
    error Unauthorized();
    error InvalidEpoch();
    error InvalidReceipt();
    error AlreadySettled();

    constructor(address registry_, bytes32 vaultId_, uint64 initialUsdc, uint64 initialBtc) {
        if (block.chainid != 31337 || registry_.code.length == 0 || vaultId_ == bytes32(0)) revert InvalidMarket();
        IAutopilotReceiptRegistry receiptRegistry = IAutopilotReceiptRegistry(registry_);
        bytes32 key;
        address publisher;
        try receiptRegistry.programKey() returns (bytes32 value) {
            key = value;
        } catch {
            revert InvalidMarket();
        }
        try receiptRegistry.publisher() returns (address value) {
            publisher = value;
        } catch {
            revert InvalidMarket();
        }
        if (key == bytes32(0) || publisher != msg.sender) revert InvalidMarket();

        registry = registry_;
        operator = msg.sender;
        vaultId = vaultId_;
        policyKey = key;
        usdc = initialUsdc;
        btc = initialBtc;
        poolUsdc = INITIAL_POOL_USDC;
        poolBtc = INITIAL_POOL_BTC;
    }

    /// @notice Starts a monotonically newer, off-chain owner-authorized grant.
    /// @dev The grant's signature is verified by the operator/publisher before
    /// this call. Existing synthetic balances are deliberately never replaced.
    function openEpoch(uint64 nextEpoch, uint64 budget, uint64 cap, uint64 slippage, uint64 expiresAt) external {
        if (msg.sender != operator) revert Unauthorized();
        // The proof can arrive after the mandate ends. Expiry governs Move
        // execution, not when the operator finishes proving that execution.
        if (nextEpoch <= epoch || budget == 0 || cap == 0 || cap > budget || slippage > MAX_SLIPPAGE_BPS || expiresAt == 0) {
            revert InvalidEpoch();
        }
        epoch = nextEpoch;
        _budget = budget;
        _cap = cap;
        _slippage = slippage;
        _expiresAt = expiresAt;
        used = 0;
        actionNonce = 0;
        emit EpochOpened(nextEpoch, budget, cap, slippage, expiresAt);
    }

    /// @notice Applies one registry-verified 152-byte policy statement.
    function settle(bytes calldata publicValues) external {
        if (msg.sender != operator) revert Unauthorized();
        if (publicValues.length != 152 || epoch == 0) revert InvalidReceipt();

        bytes32 evidenceDigest;
        assembly ("memory-safe") { evidenceDigest := calldataload(publicValues.offset) }
        if (evidenceDigest == bytes32(0)) revert InvalidReceipt();
        if (settled[evidenceDigest]) revert AlreadySettled();
        if (IAutopilotReceiptRegistry(registry).commitments(evidenceDigest) != sha256(publicValues)) revert InvalidReceipt();

        uint64 preUsdc = _u64(publicValues, 32);
        uint64 postUsdc = _u64(publicValues, 40);
        uint64 preBtc = _u64(publicValues, 48);
        uint64 postBtc = _u64(publicValues, 56);
        uint64 preUsed = _u64(publicValues, 64);
        uint64 postUsed = _u64(publicValues, 72);
        uint64 budget = _u64(publicValues, 80);
        uint64 cap = _u64(publicValues, 88);
        uint64 slippage = _u64(publicValues, 96);
        uint64 expiresAt = _u64(publicValues, 104);
        uint64 executedAt = _u64(publicValues, 112);
        uint64 preActionNonce = _u64(publicValues, 120);
        uint64 postActionNonce = _u64(publicValues, 128);
        uint64 amountIn = _u64(publicValues, 136);
        uint64 amountOut = _u64(publicValues, 144);

        if (
            preUsdc != usdc || preBtc != btc || preUsed != used || preActionNonce != actionNonce ||
            budget != _budget || cap != _cap || slippage != _slippage || expiresAt != _expiresAt ||
            executedAt >= expiresAt || executedAt > block.timestamp || amountIn == 0 || amountOut == 0 || amountIn % USDC_BASE_UNITS != 0
        ) revert InvalidReceipt();

        uint64 spent = amountIn / USDC_BASE_UNITS;
        if (
            spent > cap || preUsed > type(uint64).max - spent || postUsed != preUsed + spent || postUsed > budget ||
            preUsdc < amountIn || preBtc > type(uint64).max - amountOut || preActionNonce == type(uint64).max
        ) revert InvalidReceipt();
        if (postUsdc != preUsdc - amountIn || postBtc != preBtc + amountOut || postActionNonce != preActionNonce + 1) {
            revert InvalidReceipt();
        }
        if (poolBtc < amountOut || type(uint64).max - poolUsdc < amountIn) revert InvalidReceipt();
        uint256 minOut = (uint256(amountIn) * BTC_BASE_UNITS * (10_000 - slippage) +
            uint256(REFERENCE_USDC_PER_BTC) * USDC_BASE_UNITS * 10_000 - 1) /
            (uint256(REFERENCE_USDC_PER_BTC) * USDC_BASE_UNITS * 10_000);
        if (amountOut < minOut) revert InvalidReceipt();

        // Each asset is conserved across the vault and its local market pool.
        poolUsdc += amountIn;
        poolBtc -= amountOut;
        usdc = postUsdc;
        btc = postBtc;
        used = postUsed;
        actionNonce = postActionNonce;
        settled[evidenceDigest] = true;
        emit Settled(evidenceDigest, epoch, amountIn, amountOut);
    }

    function _u64(bytes calldata value, uint256 offset) private pure returns (uint64 result) {
        assembly ("memory-safe") { result := shr(192, calldataload(add(value.offset, offset))) }
    }
}
