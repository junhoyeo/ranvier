#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent EIP-712 reference for the Ranvier DeFi action schemas.

This is deliberately a second implementation, written from the type strings in
`crates/ranvier-core/src/eip712.rs`, so the Rust digests are checked against
something other than themselves. It prints the fixture vector and the type
hashes; `tests/eip712_vectors.rs` pins the same hex values.

Usage: python3 tools/eip712_reference.py [--json]
"""
from __future__ import annotations

import json
import sys
from typing import Iterable

from Crypto.Hash import keccak


def keccak256(data: bytes) -> bytes:
    digest = keccak.new(digest_bits=256)
    digest.update(data)
    return digest.digest()


def u256(value: int) -> bytes:
    return value.to_bytes(32, "big")


def u64(value: int) -> bytes:
    return value.to_bytes(32, "big")


def u8(value: int) -> bytes:
    return value.to_bytes(32, "big")


def address(value: bytes) -> bytes:
    assert len(value) == 20
    return b"\x00" * 12 + value


def string(value: str) -> bytes:
    return keccak256(value.encode())


DOMAIN_TAG = b"ranvier.eip712.domain.v1"
COMMON_TYPE = (
    "bytes32 instanceId,uint64 destinationChainId,bytes32 account,address wallet,"
    "bytes32 pool,bytes32 asset,string assetSymbol,uint8 assetDecimals"
)
COMMON_TAIL = (
    "uint64 maxGas,uint64 gasPrice,bytes32 gasToken,string gasSymbol,uint8 gasDecimals,"
    "string maxFeeDisplay,uint64 expirationMs,bytes32 aptosDigest"
)

ACTION_FIELDS = {
    "Supply": "bytes32 onBehalfOf,uint256 amount,string amountDisplay",
    "Borrow": "uint256 amount,string amountDisplay,uint8 interestRateMode",
    "Repay": "bytes32 onBehalfOf,uint256 amount,string amountDisplay,uint8 interestRateMode",
    "Withdraw": "bytes32 to,uint256 amount,string amountDisplay",
    "Liquidate": "bytes32 borrower,bytes32 debtAsset,uint256 amount,string amountDisplay",
    "AmmSwap": (
        "bytes32 tokenOut,string tokenOutSymbol,uint8 tokenOutDecimals,"
        "uint256 amountIn,string amountInDisplay,"
        "uint256 minAmountOut,string minAmountOutDisplay,bool exactIn,bytes32 recipient"
    ),
}

ACTION_NAMES = {
    "Supply": "Ranvier Aave Supply",
    "Borrow": "Ranvier Aave Borrow",
    "Repay": "Ranvier Aave Repay",
    "Withdraw": "Ranvier Aave Withdraw",
    "Liquidate": "Ranvier Aave Liquidate",
    "AmmSwap": "Ranvier CLMM Swap",
}


def type_string(kind: str) -> str:
    return f"{ACTION_NAMES[kind]}({COMMON_TYPE},{ACTION_FIELDS[kind]},{COMMON_TAIL})"


def type_hash(kind: str) -> bytes:
    return keccak256(type_string(kind).encode())


def domain_salt(instance_id: bytes, auth_module: bytes) -> bytes:
    return keccak256(DOMAIN_TAG + instance_id + auth_module)


def domain_separator(name: str, version: str, chain_id: int, salt: bytes) -> bytes:
    encoded = (
        keccak256(
            b"EIP712Domain(string name,string version,uint256 chainId,bytes32 salt)"
        )
        + string(name)
        + string(version)
        + u64(chain_id)
        + salt
    )
    return keccak256(encoded)


def encode_common(common: dict) -> bytes:
    return (
        common["instance_id"]
        + u64(common["destination_chain_id"])
        + common["account"]
        + address(common["wallet"])
        + common["pool"]
        + common["asset"]
        + string(common["asset_symbol"])
        + u8(common["asset_decimals"])
    )


def encode_tail(common: dict) -> bytes:
    return (
        u64(common["max_gas"])
        + u64(common["gas_price"])
        + common["gas_token"]
        + string(common["gas_symbol"])
        + u8(common["gas_decimals"])
        + string(common["max_fee_display"])
        + u64(common["expiration_ms"])
        + common["aptos_digest"]
    )


def encode_action(kind: str, action: dict) -> bytes:
    if kind == "Supply":
        return action["on_behalf_of"] + u256(action["amount"]) + string(action["amount_display"])
    if kind == "Borrow":
        return u256(action["amount"]) + string(action["amount_display"]) + u8(action["interest_rate_mode"])
    if kind == "Repay":
        return (
            action["on_behalf_of"]
            + u256(action["amount"])
            + string(action["amount_display"])
            + u8(action["interest_rate_mode"])
        )
    if kind == "Withdraw":
        return action["to"] + u256(action["amount"]) + string(action["amount_display"])
    if kind == "Liquidate":
        return (
            action["borrower"]
            + action["debt_asset"]
            + u256(action["amount"])
            + string(action["amount_display"])
        )
    if kind == "AmmSwap":
        return (
            action["token_out"]
            + string(action["token_out_symbol"])
            + u8(action["token_out_decimals"])
            + u256(action["amount_in"])
            + string(action["amount_in_display"])
            + u256(action["min_amount_out"])
            + string(action["min_amount_out_display"])
            + (b"\x00" * 31 + b"\x01" if action["exact_in"] else b"\x00" * 32)
            + action["recipient"]
        )
    raise ValueError(kind)


def struct_hash(kind: str, common: dict, action: dict) -> bytes:
    return keccak256(
        type_hash(kind) + encode_common(common) + encode_action(kind, action) + encode_tail(common)
    )


def digest(kind: str, domain: bytes, common: dict, action: dict) -> bytes:
    return keccak256(b"\x19\x01" + domain + struct_hash(kind, common, action))


def fixture() -> dict:
    instance = bytes([0x22] * 32)
    auth_module = bytes([0x77] * 32)
    common = {
        "instance_id": instance,
        "destination_chain_id": 184,
        "account": bytes([0x33] * 32),
        "wallet": bytes([0x00] * 19 + [0x11]),
        "pool": bytes([0x00] * 31 + [0x7A]),
        "asset": bytes([0x44] * 32),
        "asset_symbol": "tUSDC",
        "asset_decimals": 6,
        "max_gas": 20_000,
        "gas_price": 100,
        "gas_token": bytes([0x55] * 32),
        "gas_symbol": "TAO",
        "gas_decimals": 9,
        "max_fee_display": "0.002 TAO",
        "expiration_ms": 1_800_000_000_000,
        "aptos_digest": bytes([0x66] * 32),
    }
    actions = {
        "Supply": {
            "on_behalf_of": bytes([0x33] * 32),
            "amount": 1_500_000,
            "amount_display": "1.5 tUSDC",
        },
        "Borrow": {"amount": 1_500_000, "amount_display": "1.5 tUSDC", "interest_rate_mode": 2},
        "Repay": {
            "on_behalf_of": bytes([0x33] * 32),
            "amount": 1_500_000,
            "amount_display": "1.5 tUSDC",
            "interest_rate_mode": 2,
        },
        "Withdraw": {"to": bytes([0x33] * 32), "amount": 1_500_000, "amount_display": "1.5 tUSDC"},
        "Liquidate": {
            "borrower": bytes([0x99] * 32),
            "debt_asset": bytes([0x44] * 32),
            "amount": 1_500_000,
            "amount_display": "1.5 tUSDC",
        },
        "AmmSwap": {
            "token_out": bytes([0x88] * 32),
            "token_out_symbol": "tBTC",
            "token_out_decimals": 8,
            "amount_in": 1_500_000,
            "amount_in_display": "1.5 tUSDC",
            "min_amount_out": 62_500,
            "min_amount_out_display": "0.000625 tBTC",
            "exact_in": True,
            "recipient": bytes([0x33] * 32),
        },
    }
    salt = domain_salt(instance, auth_module)
    separator = domain_separator("Ranvier DeFi", "1", 1, salt)
    return {
        "salt": salt.hex(),
        "domain_separator": separator.hex(),
        "type_hashes": {kind: type_hash(kind).hex() for kind in ACTION_FIELDS},
        "digests": {
            kind: digest(kind, separator, common, action).hex()
            for kind, action in actions.items()
        },
    }


def main(argv: Iterable[str]) -> int:
    result = fixture()
    if "--json" in argv:
        print(json.dumps(result, indent=2))
        return 0
    for key in ("salt", "domain_separator"):
        print(f"{key}: {result[key]}")
    for kind, value in result["type_hashes"].items():
        print(f"type_hash.{kind}: {value}")
    for kind, value in result["digests"].items():
        print(f"digest.{kind}: {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
