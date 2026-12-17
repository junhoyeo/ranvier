// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

/// @notice Read-only ABI of the private chain-42 proof bulletin.
interface IAutopilotNativeReceipts {
    function POLICY() external view returns (bytes32);
    function EXECUTION() external view returns (bytes32);
    function statements(bytes32 id) external view returns (bytes32);
}

/// @notice Private-chain, synthetic single-vault settlement ledger.
/// @dev There are no tokens, deposits, transfer methods, withdrawals, public
/// custody, or value claims. A bulletin proves the selected SP1 statement only;
/// policy evidence is an operator-assigned opaque commitment, not authorization
/// of native Move execution. Deploy a separate immutable kind per vault so a
/// policy statement and an execution statement cannot settle the same ledger.
contract AutopilotNativeMarket {
    uint8 public constant POLICY = 1;
    uint8 public constant EXECUTION = 2;
    uint64 public constant INITIAL_USDC = 20_000_000_000;
    uint64 public constant INITIAL_BTC = 6_000_000;
    uint64 public constant USDC_BASE_UNITS = 1_000_000;
    uint64 public constant BTC_BASE_UNITS = 100_000_000;
    uint64 public constant REFERENCE_USDC_PER_BTC = 80_000;
    uint64 public constant MAX_SLIPPAGE_BPS = 500;

    address public immutable operator;
    address public immutable board;
    bytes32 public immutable vaultId;
    address public immutable owner;
    bytes32 public immutable agent;
    uint8 public immutable kind;
    uint64 public usdc = INITIAL_USDC;
    uint64 public btc = INITIAL_BTC;
    // Fixed synthetic maker inventory. Neither side can receive more units than
    // the other side gave up; there is no external token or TAO claim here.
    uint64 public makerUsdc;
    uint64 public makerBtc = 30_000_000;
    uint64 public used;
    uint64 public actionNonce;
    uint64 public epoch;
    bytes32 public pendingPreRoot;
    mapping(bytes32 => bool) public settled;

    uint64 private _budget;
    uint64 private _cap;
    uint64 private _slippage;
    uint64 private _expiresAt;

    event EpochOpened(uint64 indexed epoch, uint64 budget, uint64 cap, uint64 slippage, uint64 expiresAt);
    event PreRootPinned(bytes32 indexed preRoot);
    event Settled(bytes32 indexed id, bytes32 indexed digest, uint64 amountIn, uint64 amountOut);
    error InvalidMarket();
    error Unauthorized();
    error InvalidReceipt();
    error AlreadySettled();

    constructor(address board_, bytes32 vaultId_, address owner_, bytes32 agent_, uint8 kind_) {
        if (
            block.chainid != 42 || board_.code.length == 0 || vaultId_ == bytes32(0) || owner_ == address(0)
                || agent_ == bytes32(0) || (kind_ != POLICY && kind_ != EXECUTION)
        ) {
            revert InvalidMarket();
        }
        try IAutopilotNativeReceipts(board_).POLICY() returns (bytes32 policyKey) {
            if (policyKey == bytes32(0)) revert InvalidMarket();
        } catch {
            revert InvalidMarket();
        }
        operator = msg.sender;
        board = board_;
        vaultId = vaultId_;
        owner = owner_;
        agent = agent_;
        kind = kind_;
    }

    function openEpoch(uint64 nextEpoch, uint64 budget, uint64 cap, uint64 slippage, uint64 expiresAt) external {
        if (msg.sender != operator) revert Unauthorized();
        if (
            nextEpoch <= epoch || budget == 0 || cap == 0 || cap > budget || slippage > MAX_SLIPPAGE_BPS
                || expiresAt == 0
        ) revert InvalidMarket();
        if (pendingPreRoot != bytes32(0)) revert InvalidMarket();
        epoch = nextEpoch;
        _budget = budget;
        _cap = cap;
        _slippage = slippage;
        _expiresAt = expiresAt;
        used = 0;
        actionNonce = 0;
        emit EpochOpened(nextEpoch, budget, cap, slippage, expiresAt);
    }

    function pinPreRoot(bytes32 root) external {
        if (msg.sender != operator) revert Unauthorized();
        if (kind != EXECUTION || root == bytes32(0) || pendingPreRoot != bytes32(0)) revert InvalidMarket();
        pendingPreRoot = root;
        emit PreRootPinned(root);
    }

    function settlePolicy(bytes calldata values) external {
        _settlePolicy(values);
    }

    function settleExecution(bytes calldata values) external {
        _settleExecution(values);
    }

    function _settlePolicy(bytes calldata values) private {
        if (msg.sender != operator) revert Unauthorized();
        if (kind != POLICY || values.length != 152 || epoch == 0) revert InvalidReceipt();
        bytes32 id = _word(values, 0);
        _bulletin(id, values);
        uint64 preUsdc = _u64(values, 32);
        uint64 postUsdc = _u64(values, 40);
        uint64 preBtc = _u64(values, 48);
        uint64 postBtc = _u64(values, 56);
        uint64 preUsed = _u64(values, 64);
        uint64 postUsed = _u64(values, 72);
        uint64 budget = _u64(values, 80);
        uint64 cap = _u64(values, 88);
        uint64 slip = _u64(values, 96);
        uint64 expires = _u64(values, 104);
        uint64 executed = _u64(values, 112);
        uint64 preNonce = _u64(values, 120);
        uint64 postNonce = _u64(values, 128);
        uint64 amountIn = _u64(values, 136);
        uint64 amountOut = _u64(values, 144);
        if (
            preUsdc != usdc || preBtc != btc || preUsed != used || preNonce != actionNonce || budget != _budget
                || cap != _cap || slip != _slippage || expires != _expiresAt || executed >= expires || amountIn == 0
                || amountOut == 0 || amountIn % USDC_BASE_UNITS != 0
        ) revert InvalidReceipt();
        uint64 whole = amountIn / USDC_BASE_UNITS;
        if (
            whole > cap || preUsed > type(uint64).max - whole || postUsed != preUsed + whole || postUsed > budget
                || preUsdc < amountIn || preBtc > type(uint64).max - amountOut || postUsdc != preUsdc - amountIn
                || postBtc != preBtc + amountOut || preNonce == type(uint64).max || postNonce != preNonce + 1
        ) revert InvalidReceipt();
        uint256 minOut =
            (uint256(amountIn)
                    * BTC_BASE_UNITS
                    * (10_000 - slip)
                    + uint256(REFERENCE_USDC_PER_BTC)
                    * USDC_BASE_UNITS
                    * 10_000
                    - 1) / (uint256(REFERENCE_USDC_PER_BTC) * USDC_BASE_UNITS * 10_000);
        if (amountOut < minOut) revert InvalidReceipt();
        _fill(amountIn, amountOut);
        used = postUsed;
        actionNonce = postNonce;
        emit Settled(id, sha256(values), amountIn, amountOut);
    }

    function _settleExecution(bytes calldata values) private {
        if (msg.sender != operator) revert Unauthorized();
        if (kind != EXECUTION || values.length != 282) revert InvalidReceipt();
        bytes32 id = _word(values, 78);
        if (settled[id]) revert AlreadySettled();
        if (pendingPreRoot == bytes32(0)) revert InvalidReceipt();
        _bulletin(id, values);
        if (
            _word(values, 14) != pendingPreRoot || _word(values, 46) == bytes32(0) || _word(values, 110) == bytes32(0)
                || _word(values, 142) != vaultId || _word(values, 174) != agent || _address(values, 206) != owner
                || _u8(values, 0) != 0x52 || _u8(values, 1) != 0x56 || _u8(values, 2) != 0x41 || _u8(values, 3) != 0x45
                || _u8(values, 4) != 1 || _u8(values, 5) != 4 || _u64(values, 226) == 0
                || _u64(values, 226) >= _expiresAt
        ) revert InvalidReceipt();
        uint64 receiptEpoch = _u64(values, 234);
        uint64 nonce = _u64(values, 242);
        uint64 input = _u64(values, 250);
        uint64 output = _u64(values, 258);
        uint64 minimum = _u64(values, 266);
        uint64 spentAfter = _u64(values, 274);
        if (
            epoch == 0 || receiptEpoch != epoch || nonce != actionNonce || input == 0 || output < minimum
                || input % USDC_BASE_UNITS != 0 || input / USDC_BASE_UNITS > _cap || usdc < input
                || btc > type(uint64).max - output || used > type(uint64).max - input / USDC_BASE_UNITS
                || nonce == type(uint64).max
        ) revert InvalidReceipt();
        uint64 nextUsed = used + input / USDC_BASE_UNITS;
        uint256 priceFloor =
            (uint256(input)
                    * BTC_BASE_UNITS
                    * (10_000 - _slippage)
                    + uint256(REFERENCE_USDC_PER_BTC)
                    * USDC_BASE_UNITS
                    * 10_000
                    - 1) / (uint256(REFERENCE_USDC_PER_BTC) * USDC_BASE_UNITS * 10_000);
        if (nextUsed > _budget || spentAfter != nextUsed * USDC_BASE_UNITS || minimum < priceFloor) {
            revert InvalidReceipt();
        }
        _fill(input, output);
        used = nextUsed;
        actionNonce = nonce + 1;
        pendingPreRoot = bytes32(0);
        emit Settled(id, sha256(values), input, output);
    }

    function _fill(uint64 amountIn, uint64 amountOut) private {
        if (makerBtc < amountOut) revert InvalidReceipt();
        usdc -= amountIn;
        btc += amountOut;
        makerUsdc += amountIn;
        makerBtc -= amountOut;
    }

    function _bulletin(bytes32 id, bytes calldata values) private {
        if (id == bytes32(0) || settled[id]) revert AlreadySettled();
        if (IAutopilotNativeReceipts(board).statements(id) != sha256(values)) revert InvalidReceipt();
        settled[id] = true;
    }

    function _u8(bytes calldata v, uint256 o) private pure returns (uint8 r) {
        assembly ("memory-safe") { r := byte(0, calldataload(add(v.offset, o))) }
    }

    function _u64(bytes calldata v, uint256 o) private pure returns (uint64 r) {
        assembly ("memory-safe") { r := shr(192, calldataload(add(v.offset, o))) }
    }

    function _word(bytes calldata v, uint256 o) private pure returns (bytes32 r) {
        assembly ("memory-safe") { r := calldataload(add(v.offset, o)) }
    }

    function _address(bytes calldata v, uint256 o) private pure returns (address r) {
        assembly ("memory-safe") { r := shr(96, calldataload(add(v.offset, o))) }
    }
}
