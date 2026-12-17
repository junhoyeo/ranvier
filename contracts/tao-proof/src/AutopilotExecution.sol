// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {ISP1Verifier} from "./ISP1Verifier.sol";

interface IAutopilotExecutionReserve {
    function execution() external view returns (address);
    function readyForSettlement(uint64 ownerUsdc, uint64 ownerBtc) external view returns (bool);
}

/// @notice Anvil-only synthetic settlement for a proved, signed Move swap.
/// @dev This contract verifies an SP1 Groth16 receipt against `programKey`.
/// It does not establish public-chain finality, custody, asset backing, or that
/// a later lab snapshot descends from an earlier one. The operator must pin the
/// native pre-root for every swap; this is intentional because lab-time
/// injection can make the next parent root differ from the previous post-root.
contract AutopilotExecution {
    uint64 public constant USDC_BASE_UNITS = 1_000_000;

    address public immutable operator;
    ISP1Verifier public immutable verifier;
    bytes32 public immutable programKey;
    bytes32 public immutable vaultId;
    bytes32 public immutable agent;
    address public immutable owner;
    uint8 public immutable moveChainId;

    uint64 public usdc;
    uint64 public btc;
    /// @notice Cumulative grant spend in tUSDC base units (six decimals).
    uint64 public spent;
    uint64 public actionNonce;
    uint64 public epoch;
    bool public frozen;
    address public reserve;
    bytes32 public pendingPreRoot;
    bytes32 public lastPostRoot;
    mapping(bytes32 => bool) public settled;
    mapping(bytes32 => bool) public settledTransactions;

    event PreRootPinned(bytes32 indexed preRoot);
    event Frozen(address indexed owner);
    event ReserveBound(address indexed reserve);
    event ExecutionSettled(
        bytes32 indexed receiptDigest,
        bytes32 indexed signedTransactionHash,
        bytes32 indexed postRoot,
        uint64 amountIn,
        uint64 amountOut
    );

    error InvalidExecution();
    error Unauthorized();
    error PreRootAlreadyPinned();
    error AlreadySettled();
    error FrozenExecution();
    error ReserveAlreadyBound();

    constructor(
        address verifier_,
        bytes32 programKey_,
        bytes32 vaultId_,
        bytes32 agent_,
        address owner_,
        uint8 moveChainId_,
        bytes32 initialTrustedPreRoot,
        uint64 initialUsdc,
        uint64 initialBtc,
        uint64 initialSpent,
        uint64 initialActionNonce
    ) {
        if (
            block.chainid != 31337 || verifier_.code.length == 0 || programKey_ == bytes32(0) || vaultId_ == bytes32(0)
                || agent_ == bytes32(0) || owner_ == address(0) || moveChainId_ == 0
        ) revert InvalidExecution();
        operator = msg.sender;
        verifier = ISP1Verifier(verifier_);
        programKey = programKey_;
        vaultId = vaultId_;
        agent = agent_;
        owner = owner_;
        moveChainId = moveChainId_;
        pendingPreRoot = initialTrustedPreRoot;
        usdc = initialUsdc;
        btc = initialBtc;
        spent = initialSpent;
        actionNonce = initialActionNonce;
        emit PreRootPinned(initialTrustedPreRoot);
    }

    /// @notice Pins the exact native parent root expected by the next receipt.
    /// @dev Only one root can be pending. It is consumed atomically by settle.
    function pinPreRoot(bytes32 preRoot) external {
        if (msg.sender != operator) revert Unauthorized();
        if (frozen) revert FrozenExecution();
        if (preRoot == bytes32(0) || pendingPreRoot != bytes32(0)) revert PreRootAlreadyPinned();
        pendingPreRoot = preRoot;
        emit PreRootPinned(preRoot);
    }

    /// @notice Permanently closes this lab execution ledger before reserve exits.
    /// @dev Only its immutable EVM owner can freeze, and no function unfreezes it.
    function freeze() external {
        if (msg.sender != owner) revert Unauthorized();
        if (frozen) revert FrozenExecution();
        frozen = true;
        pendingPreRoot = bytes32(0);
        emit Frozen(msg.sender);
    }

    /// @notice Links one Anvil test-token reserve before this ledger has settled.
    /// @dev The reserve must itself report this ledger as its immutable execution.
    /// Leaving it unbound preserves the standalone synthetic-ledger profile.
    function bindReserve(address reserve_) external {
        if (msg.sender != operator) revert Unauthorized();
        if (
            frozen || reserve != address(0) || reserve_.code.length == 0 || epoch != 0 || actionNonce != 0 || spent != 0
        ) {
            revert ReserveAlreadyBound();
        }
        try IAutopilotExecutionReserve(reserve_).execution() returns (address value) {
            if (value != address(this)) revert InvalidExecution();
        } catch {
            revert InvalidExecution();
        }
        reserve = reserve_;
        emit ReserveBound(reserve_);
    }

    /// @notice Verify a signed Move execution receipt and atomically settle its
    /// synthetic balance delta. Public bytes use the RVAE v1 canonical layout.
    function settle(bytes calldata publicValues, bytes calldata proof) external {
        if (msg.sender != operator) revert Unauthorized();
        if (frozen) revert FrozenExecution();
        if (publicValues.length != 282) revert InvalidExecution();

        bytes32 receiptDigest = sha256(publicValues);
        if (settled[receiptDigest]) revert AlreadySettled();
        if (pendingPreRoot == bytes32(0)) revert InvalidExecution();

        // An actual SP1 Groth16 verifier performs proof/key/public-value binding.
        verifier.verifyProof(programKey, publicValues, proof);

        if (_u32(publicValues, 0) != 0x52564145 || _u8(publicValues, 4) != 1 || _u8(publicValues, 5) != moveChainId) {
            revert InvalidExecution();
        }

        bytes32 preRoot = _word(publicValues, 14);
        bytes32 postRoot = _word(publicValues, 46);
        bytes32 signedTransactionHash = _word(publicValues, 78);
        bytes32 outputsHash = _word(publicValues, 110);
        bytes32 receiptVault = _word(publicValues, 142);
        bytes32 receiptAgent = _word(publicValues, 174);
        address receiptOwner = _address(publicValues, 206);
        uint64 executedAt = _u64(publicValues, 226);
        uint64 receiptEpoch = _u64(publicValues, 234);
        uint64 receiptNonce = _u64(publicValues, 242);
        uint64 amountIn = _u64(publicValues, 250);
        uint64 amountOut = _u64(publicValues, 258);
        uint64 minOutput = _u64(publicValues, 266);
        uint64 spentAfter = _u64(publicValues, 274);

        if (
            _u64(publicValues, 6) == 0 || preRoot != pendingPreRoot || postRoot == bytes32(0)
                || signedTransactionHash == bytes32(0) || outputsHash == bytes32(0) || receiptVault != vaultId
                || receiptAgent != agent || receiptOwner != owner || executedAt == 0 || receiptEpoch == 0
                || amountIn == 0 || amountOut == 0 || minOutput == 0 || amountOut < minOutput
                || amountIn % USDC_BASE_UNITS != 0 || usdc < amountIn || btc > type(uint64).max - amountOut
                || actionNonce == type(uint64).max || spent > type(uint64).max - amountIn
        ) revert InvalidExecution();
        if (epoch != 0 && receiptEpoch < epoch) revert InvalidExecution();
        if (receiptEpoch == epoch && epoch != 0 && receiptNonce != actionNonce) revert InvalidExecution();
        if (receiptEpoch > epoch || epoch == 0) {
            // A new wallet-authorized Move grant begins a fresh action stream.
            if (receiptNonce != 0 || spentAfter != amountIn) revert InvalidExecution();
        }
        uint64 nextSpent = receiptEpoch > epoch ? amountIn : spent + amountIn;
        if (spentAfter != nextSpent || settledTransactions[signedTransactionHash]) revert InvalidExecution();
        uint64 postUsdc = usdc - amountIn;
        uint64 postBtc = btc + amountOut;
        if (reserve != address(0)) {
            try IAutopilotExecutionReserve(reserve).readyForSettlement(postUsdc, postBtc) returns (bool ready) {
                if (!ready) revert InvalidExecution();
            } catch {
                revert InvalidExecution();
            }
        }

        _beforeSettle(publicValues);

        usdc = postUsdc;
        btc = postBtc;
        spent = spentAfter;
        actionNonce = receiptNonce + 1;
        epoch = receiptEpoch;
        lastPostRoot = postRoot;
        pendingPreRoot = bytes32(0);
        settled[receiptDigest] = true;
        settledTransactions[signedTransactionHash] = true;
        emit ExecutionSettled(receiptDigest, signedTransactionHash, postRoot, amountIn, amountOut);
    }

    /// @dev Extension point for local profiles that add authorization checks.
    /// The base profile intentionally has no additional authorization state.
    function _beforeSettle(bytes calldata) internal view virtual {}

    function _u8(bytes calldata value, uint256 offset) private pure returns (uint8 result) {
        assembly ("memory-safe") { result := byte(0, calldataload(add(value.offset, offset))) }
    }

    function _u32(bytes calldata value, uint256 offset) private pure returns (bytes4 result) {
        assembly ("memory-safe") { result := calldataload(add(value.offset, offset)) }
    }

    function _u64(bytes calldata value, uint256 offset) internal pure returns (uint64 result) {
        assembly ("memory-safe") { result := shr(192, calldataload(add(value.offset, offset))) }
    }

    function _word(bytes calldata value, uint256 offset) private pure returns (bytes32 result) {
        assembly ("memory-safe") { result := calldataload(add(value.offset, offset)) }
    }

    function _address(bytes calldata value, uint256 offset) private pure returns (address result) {
        assembly ("memory-safe") { result := shr(96, calldataload(add(value.offset, offset))) }
    }
}
