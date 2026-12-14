#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Derive an experimental Move account from an Ethereum address, without signing."""

import argparse
import hashlib
import json
import re

MODULE_ADDRESSES = {"prototype": 0xCAFE, "chain184": 0x1}
MODULE = "eip712_account"
FUNCTION = "authenticate"


def bcs_bytes(data: bytes) -> bytes:
    # All strings and byte vectors in these fixed FunctionInfo/key profiles have
    # lengths below 128: their complete ULEB128 prefix is exactly one byte.
    if len(data) >= 128:
        raise ValueError("unexpected BCS field length for this profile")
    return bytes([len(data)]) + data


def derive_from_bytes(profile: str, eoa: bytes) -> dict[str, str]:
    """Map 20 address bytes; encoded display text is not an abstract public key."""
    if not isinstance(eoa, bytes) or len(eoa) != 20:
        raise ValueError("wallet must be exactly 20 raw bytes")
    if profile not in MODULE_ADDRESSES:
        raise ValueError(f"unknown experimental profile: {profile}")
    module_address = MODULE_ADDRESSES[profile]
    function_info = module_address.to_bytes(32, "big") + bcs_bytes(MODULE.encode()) + bcs_bytes(FUNCTION.encode())
    abstract_key = bcs_bytes(b"ranvier.ethereum.eoa.v1" + eoa)
    # Aptos wraps the abstract key again, then appends the derivable-AA scheme byte.
    account = hashlib.sha3_256(function_info + bcs_bytes(abstract_key) + b"\x05").hexdigest()
    return {
        "authenticator": f"{module_address:#x}::{MODULE}::{FUNCTION}",
        "wallet": "0x" + eoa.hex(),
        "abstractPublicKey": "0x" + abstract_key.hex(),
        "account": "0x" + account,
    }


def derive(profile: str, wallet: str) -> dict[str, str]:
    if not isinstance(wallet, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", wallet):
        raise ValueError("wallet must be 0x followed by exactly 40 hex digits")
    return derive_from_bytes(profile, bytes.fromhex(wallet[2:]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, choices=MODULE_ADDRESSES)
    parser.add_argument("wallet", help="0x-prefixed 20-byte public Ethereum address")
    args = parser.parse_args()
    try:
        print(json.dumps(derive(args.profile, args.wallet), indent=2))
    except ValueError as exc:
        parser.error(str(exc))
