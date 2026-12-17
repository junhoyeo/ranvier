// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {AutopilotExecution} from "./AutopilotExecution.sol";

/// @notice Anvil-only execution ledger that additionally binds a canonical
/// wallet-signed Move mandate before accepting an already-proved receipt.
/// @dev The Move authorization remains authoritative. This mirrors its exact
/// EIP-712 Grant domain for a local synthetic reserve; it neither transfers nor
/// custodies public assets.
contract AutopilotMandatedExecution is AutopilotExecution {
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,bytes32 salt)");
    bytes32 private constant MANDATE_TYPEHASH = keccak256(
        "Mandate(address owner,bytes32 agent,bytes32 vaultModule,string action,string market,uint64 budgetUSDC,uint64 perTradeUSDC,uint64 slippageBps,uint64 expiresAt,uint64 nonce)"
    );
    bytes32 private constant NAME_HASH = keccak256("Ranvier Autopilot");
    bytes32 private constant VERSION_HASH = keccak256("1");
    bytes32 private constant VAULT_MODULE = bytes32(uint256(0x5a17));
    bytes32 private constant GRANT_HASH = keccak256("Grant");
    bytes32 private constant MARKET_HASH = keccak256("FlowX tUSDC/tBTC 0.05%");
    uint64 private constant MAX_BUDGET = 20_000;
    uint64 private constant MAX_SLIPPAGE = 500;
    uint256 private constant SECP256K1_HALF_ORDER = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    bytes32 public immutable instance;
    uint64 public authorizedEpoch;
    bytes32 public mandateDigest;
    uint64 private _budget;
    uint64 private _cap;
    uint64 private _slippage;
    uint64 private _expiresAt;

    error InvalidMandate();
    event MandateAuthorized(uint64 indexed epoch, bytes32 indexed digest);

    constructor(
        address verifier_,
        bytes32 programKey_,
        bytes32 vaultId_,
        bytes32 agent_,
        address owner_,
        bytes32 instance_
    )
        AutopilotExecution(
            verifier_, programKey_, vaultId_, agent_, owner_, 4, bytes32(0), 20_000_000_000, 6_000_000, 0, 0
        )
    {
        if (instance_ == bytes32(0)) revert InvalidMandate();
        instance = instance_;
    }

    function digestFor(uint64 budget, uint64 cap, uint64 slippageBps, uint64 expiresAt, uint64 nonce)
        public
        view
        returns (bytes32)
    {
        bytes32 domain = keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, uint256(1), instance));
        bytes32 terms = keccak256(
            abi.encode(
                MANDATE_TYPEHASH,
                owner,
                agent,
                VAULT_MODULE,
                GRANT_HASH,
                MARKET_HASH,
                uint256(budget),
                uint256(cap),
                uint256(slippageBps),
                uint256(expiresAt),
                uint256(nonce)
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domain, terms));
    }

    /// @notice Records a newer signed Grant; skipped nonce/epoch values are
    /// allowed because a native Move revoke may have consumed an intermediate one.
    function authorize(
        uint64 budget,
        uint64 cap,
        uint64 slippageBps,
        uint64 expiresAt,
        uint64 nonce,
        bytes calldata signature
    ) external {
        if (msg.sender != operator) revert Unauthorized();
        if (
            frozen || pendingPreRoot != bytes32(0) || nonce == type(uint64).max || nonce + 1 <= authorizedEpoch
                || budget == 0 || budget > MAX_BUDGET || cap == 0 || cap > budget || slippageBps > MAX_SLIPPAGE
                || expiresAt == 0
        ) revert InvalidMandate();
        bytes32 digest = digestFor(budget, cap, slippageBps, expiresAt, nonce);
        if (_recover(digest, signature) != owner) revert InvalidMandate();
        authorizedEpoch = nonce + 1;
        mandateDigest = digest;
        _budget = budget;
        _cap = cap;
        _slippage = slippageBps;
        _expiresAt = expiresAt;
        emit MandateAuthorized(authorizedEpoch, digest);
    }

    function _beforeSettle(bytes calldata values) internal view override {
        if (reserve == address(0) || authorizedEpoch == 0) revert InvalidMandate();
        uint64 executedAt = _u64(values, 226);
        uint64 receiptEpoch = _u64(values, 234);
        uint64 amountIn = _u64(values, 250);
        uint64 minOutput = _u64(values, 266);
        uint64 spentAfter = _u64(values, 274);
        uint64 whole = amountIn / USDC_BASE_UNITS;
        uint256 priceFloor = (uint256(amountIn) * (10_000 - _slippage) + 7_999_999) / 8_000_000;
        if (
            receiptEpoch != authorizedEpoch || executedAt >= _expiresAt || whole > _cap
                || spentAfter > _budget * USDC_BASE_UNITS || minOutput < priceFloor
        ) revert InvalidMandate();
    }

    function _recover(bytes32 digest, bytes calldata signature) private pure returns (address) {
        if (signature.length != 65) revert InvalidMandate();
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        if (v != 27 && v != 28 || uint256(s) == 0 || uint256(s) > SECP256K1_HALF_ORDER) revert InvalidMandate();
        address recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0)) revert InvalidMandate();
        return recovered;
    }
}
