#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Encode unified TEST guest context or derive its ExecutionSpec.

This is a byte codec, not authentication. The caller must independently read
finalized publication, accepted head and mapped vault account from the pinned
private chain; the receiving vault must pin the resulting ExecutionSpec.
"""
import hashlib
import json
import sys
from encode import context_bcs, fixed

DOMAIN = b"ranvier/local-unified-chain184/deposit-and-signed/v1\0"
GENESIS = "ae5c3b85624286b0b7718cb9a92311f3089f451ea1d4df94f9a7b0bd6b0447e7"
FRAMEWORK = "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf"
ALPHA = "636a4b6dc78035598db6a98826057fc1320d229d004c188377867ddd22f21a21"
VAULT_MODULE = "5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb"

def execution_spec(vault_native_account):
    account = fixed(vault_native_account, 32)
    if account == bytes(32):
        raise ValueError("zero vault account")
    return hashlib.sha256(DOMAIN + b"".join(bytes.fromhex(x) for x in
        (GENESIS, FRAMEWORK, ALPHA, VAULT_MODULE)) + account).digest()

def unified_context_bcs(c, p, vault_native_account):
    # Validate the nonzero account through the same fixed spec preimage.
    execution_spec(vault_native_account)
    return context_bcs(c, p) + fixed(vault_native_account, 32)

if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("context", "spec"):
        raise SystemExit("usage: unified_context.py context|spec INPUT.json")
    with open(sys.argv[2], encoding="utf-8") as f:
        data = json.load(f)
    account = data["vault_native_account"]
    result = (unified_context_bcs(data["context"], data["publication"], account)
        if sys.argv[1] == "context" else execution_spec(account))
    sys.stdout.buffer.write(result)
