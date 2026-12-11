#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Decode canonical publication-v2 bytes. Does not authenticate a proof or chain."""
import json
import sys
from pathlib import Path
import encode

def decode_public(data):
    if len(data) != 873 or not data.startswith(encode.PUBLIC):
        raise ValueError("invalid publication-v2 bytes")
    at = len(encode.PUBLIC)
    publication_id = data[at:at+32].hex(); at += 32
    if data[at:at+len(encode.STATEMENT)] != encode.STATEMENT:
        raise ValueError("invalid statement domain")
    at += len(encode.STATEMENT)
    def raw(n):
        nonlocal at
        value = data[at:at+n]
        if len(value) != n: raise ValueError("truncated statement")
        at += n
        return value
    def number(n): return int.from_bytes(raw(n), "big")
    def digest(): return raw(32).hex()
    s = {key:digest() for key in ("instance", "vkey", "proof_system", "execution_spec", "fee_policy", "predecessor")}
    s.update(height=number(8), epoch=number(8), mode=number(1), input_count=number(8), kept_count=number(8))
    for key in ("ordered_inputs", "outputs", "tao_effects", "alpha_effects", "pre_state_root"):
        s[key] = digest()
    s.update(pre_version=number(8), post_state_root=digest(), post_version=number(8))
    def boundary():
        b = dict(deposits_count=number(8), deposits_digest=digest())
        for key in ("deposits_cumulative", "supply", "issued_withdrawals", "issued_deposit_refunds",
                    "fee_account_transferred", "escrow_deposited", "escrow_refunded"):
            b[key] = number(16)
        return b
    s["old"] = boundary(); s["new"] = boundary()
    s.update(outbox_count=number(8), outbox_root=digest())
    if at != len(data) or encode.statement(s) != data[len(encode.PUBLIC)+32:]:
        raise ValueError("noncanonical statement")
    return {"publication_id":publication_id, "statement":s}

if __name__ == "__main__":
    if len(sys.argv) != 2: raise SystemExit("usage: decode_public.py PUBLIC.bin")
    print(json.dumps(decode_public(Path(sys.argv[1]).read_bytes()), indent=2))
