#!/usr/bin/env python3
"""Independent byte codec only: does not authenticate any supplied value."""
import hashlib
import json
import sys

PUBLIC = b"ranvier/tao-proof/publication/v2\0"
STATEMENT = b"ranvier/tao-proof/statement/v1\0"
PUBLICATION = b"ranvier/local-native-inbox-publication/v1\0"

def uint(x, n):
    if not isinstance(x, int) or isinstance(x, bool) or not 0 <= x < 1 << (8*n):
        raise ValueError("integer out of range")
    return x.to_bytes(n, "big")

def fixed(x, n):
    v = bytes.fromhex(x.removeprefix("0x"))
    if len(v) != n:
        raise ValueError("wrong fixed-byte length")
    return v

def boundary(b):
    return (uint(b["deposits_count"], 8) + fixed(b["deposits_digest"], 32)
        + b"".join(uint(b[k], 16) for k in ("deposits_cumulative", "supply",
          "issued_withdrawals", "issued_deposit_refunds", "fee_account_transferred",
          "escrow_deposited", "escrow_refunded")))

def statement(s):
    out = STATEMENT + b"".join(fixed(s[k],32) for k in
        ("instance","vkey","proof_system","execution_spec","fee_policy","predecessor"))
    out += uint(s["height"],8) + uint(s["epoch"],8) + uint(s["mode"],1)
    out += uint(s["input_count"],8) + uint(s["kept_count"],8)
    out += b"".join(fixed(s[k],32) for k in
        ("ordered_inputs","outputs","tao_effects","alpha_effects","pre_state_root"))
    out += uint(s["pre_version"],8) + fixed(s["post_state_root"],32) + uint(s["post_version"],8)
    out += boundary(s["old"]) + boundary(s["new"])
    out += uint(s["outbox_count"],8) + fixed(s["outbox_root"],32)
    assert len(out) == 808
    return out

def publication_id(chain_id, inbox, instance, p):
    data = PUBLICATION + uint(chain_id,32) + fixed(inbox,20) + fixed(instance,32)
    data += fixed(p["ordered_inputs"],32) + uint(p["input_count"],8)
    data += fixed(p["predecessor"],32) + uint(p["epoch"],8) + uint(p["mode"],1)
    data += uint(p["visible_count"],8) + uint(p["eligible_count"],8)
    data += b"".join(uint(p[k],32) for k in ("height","timestamp","cutoff"))
    return hashlib.sha256(data).digest()

def public_values(s, chain_id, inbox, p):
    return PUBLIC + publication_id(chain_id, inbox, s["instance"], p) + statement(s)

if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as f:
        x = json.load(f)
    sys.stdout.buffer.write(public_values(x["statement"], x["chain_id"], x["inbox"], x["publication"]))
