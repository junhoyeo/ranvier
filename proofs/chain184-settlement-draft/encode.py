#!/usr/bin/env python3
"""Independent byte codec only: does not authenticate any supplied value."""
import hashlib
import json
import sys

PUBLIC = b"ranvier/tao-proof/publication/v2\0"
STATEMENT = b"ranvier/tao-proof/statement/v1\0"
PUBLICATION = b"ranvier/local-native-inbox-publication/v1\0"
SP1_GROTH16_V61_TAG = b"ranvier/proof-system/sp1-groth16/v6.1.0\0"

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

def alpha_state(s):
    return (b"".join(uint(s[k], 8) for k in ("vault", "grant_remaining", "receipts"))
            + bytes((int(s["nonce0_used"]), int(s["nonce1_used"]))) + uint(s["payee_balance"], 8))

def alpha_row(e):
    out = b"".join(fixed(e[k], 32) for k in ("signed_sha3", "asset_type_bcs_sha3", "metadata",
        "fixture_module_sha3", "vault_module_sha3", "owner", "agent", "sponsor", "payee"))
    out += b"".join(uint(e[k], 8) for k in ("sequence", "nonce", "requested", "paid", "grant_id", "grant_total"))
    return out + uint(e["status"], 1) + uint(e["abort_code"], 8) + alpha_state(e["before"]) + alpha_state(e["after"])

def check_publication_time(publication_seconds, parent_microseconds, expirations, capability_expirations):
    if not 0 <= publication_seconds < 2**64 or not 0 <= parent_microseconds < 2**64:
        raise ValueError("time outside supported range")
    if parent_microseconds > publication_seconds * 1_000_000:
        raise ValueError("parent clock after publication")
    if len(expirations) != 2 or any(not 0 <= expiry < 2**64 or expiry <= publication_seconds for expiry in expirations):
        raise ValueError("transaction expired at publication")
    if len(capability_expirations) != 2 or any(not 0 <= expiry < 2**64 or expiry < publication_seconds for expiry in capability_expirations):
        raise ValueError("capability expired at publication")

def check_payment_replay(parent_sequence, replay_protectors):
    if not 0 <= parent_sequence < 2**64 or len(replay_protectors) != 2:
        raise ValueError("invalid payment replay input")
    for index, replay in enumerate(replay_protectors):
        if replay["kind"] != "sequence_number" or parent_sequence + index >= 2**64 or replay["value"] != parent_sequence + index:
            raise ValueError("unsupported replay protector or wrong sender sequence")

def from_observations(c, p, o, envelope):
    """Encode independently exported execution observations; this does not run or verify the VM."""
    check_publication_time(p["timestamp"], o["parent_clock_microseconds"], o["expiration_timestamp_secs"], o["capability_expirations"])
    check_payment_replay(o["parent_sequence"], o["replay_protectors"])
    instance = "888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb"
    ordered = hashlib.sha3_256(envelope).hexdigest()
    if ordered != p["ordered_inputs"].removeprefix("0x").lower(): raise ValueError("publication mismatch")
    if p["predecessor"] != c["predecessor"] or p["epoch"] != c["epoch"] or p["mode"] != c["mode"] or c["mode"] != 0 or p["input_count"] != 2: raise ValueError("context mismatch")
    old = c["old"].copy()
    if old["deposits_count"] != o["consumed_next_index"] or old["deposits_digest"] != o["consumed_prefix_digest"] or old["deposits_cumulative"] != o["consumed_cumulative_rao"] or old["supply"] != o["pre_supply"] or o["pre_supply"] != o["post_supply"]: raise ValueError("boundary mismatch")
    if c["pre_root"] != o["pre_root"] or c["pre_version"] + 2 != o["post_version"]: raise ValueError("root/version mismatch")
    if o["holding_after"] - o["holding_before"] != o["holding_inflow_rao"]: raise ValueError("holding mismatch")
    new = old.copy(); new["supply"] = o["post_supply"]
    new["fee_account_transferred"] += o["holding_inflow_rao"]
    output_hash = hashlib.sha3_256(bytes.fromhex(o["outputs_bcs"].removeprefix("0x"))).hexdigest()
    alpha_pre = b"ranvier/qualification/fixture-alpha-effects/v1\0" + fixed(instance,32) + uint(c["epoch"],8) + uint(c["height"],8)
    alpha_pre += b"".join(fixed(v,32) for v in (ordered,output_hash,o["pre_root"],o["post_root"]))
    alpha_pre += uint(len(o["alpha_effects"]),8) + b"".join(alpha_row(e) for e in o["alpha_effects"])
    tao_pre = b"ranvier/tao-proof/tao-effects/v1\0" + fixed(instance,32) + uint(c["epoch"],8) + uint(c["height"],8) + boundary(old) + boundary(new) + uint(0,8) + bytes(32)
    s = dict(instance=instance, vkey=c["vkey"], proof_system=hashlib.sha256(SP1_GROTH16_V61_TAG).hexdigest(), execution_spec="97859ba1b9dae51c4f91dd8e63da729aae320256aeb4439b7a584b6d94f57962", fee_policy="ce8f2b6be45ebbbaebe4a78881c5f0650e4280df806102db640fe2843a797495", predecessor=c["predecessor"], height=c["height"], epoch=c["epoch"], mode=c["mode"], input_count=2, kept_count=2, ordered_inputs=ordered, outputs=output_hash, tao_effects=hashlib.sha256(tao_pre).hexdigest(), alpha_effects=hashlib.sha256(alpha_pre).hexdigest(), pre_state_root=o["pre_root"], pre_version=c["pre_version"], post_state_root=o["post_root"], post_version=o["post_version"], old=old, new=new, outbox_count=0, outbox_root=bytes(32).hex())
    return public_values(s, p["chain_id"], p["inbox"], p)

def little(x, n):
    return uint(x,n)[::-1]

def context_bcs(c, p):
    b = c["old"]
    out = fixed(c["vkey"],32) + fixed(c["predecessor"],32) + little(c["height"],8) + little(c["epoch"],8) + little(c["mode"],1)
    out += fixed(c["pre_root"],32) + little(c["pre_version"],8)
    out += little(b["deposits_count"],8) + fixed(b["deposits_digest"],32)
    out += b"".join(little(b[k],16) for k in ("deposits_cumulative","supply","issued_withdrawals","issued_deposit_refunds","fee_account_transferred","escrow_deposited","escrow_refunded"))
    out += uint(p["chain_id"],32) + fixed(p["inbox"],20) + fixed(p["ordered_inputs"],32) + little(p["input_count"],8)
    out += fixed(p["predecessor"],32) + little(p["epoch"],8) + little(p["mode"],1)
    out += little(p["visible_count"],8) + little(p["eligible_count"],8)
    out += b"".join(uint(p[k],32) for k in ("height","timestamp","cutoff"))
    return out

if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("context", "public", "statement"):
        raise SystemExit("usage: encode.py context|public|statement INPUT.json")
    with open(sys.argv[2], encoding="utf-8") as f:
        x = json.load(f)
    if sys.argv[1] == "context": result = context_bcs(x["context"], x["publication"])
    elif sys.argv[1] == "public": result = from_observations(x["context"], x["publication"], x["observations"], bytes.fromhex(x["envelope_hex"].removeprefix("0x")))
    else: result = public_values(x["statement"], x["chain_id"], x["inbox"], x["publication"])
    sys.stdout.buffer.write(result)
