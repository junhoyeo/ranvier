"""Reconstruct the fixture-only Alpha effects commitments; this does not verify execution."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURE = bytes.fromhex("929748b22199ebe18284ee73947e831ab99a20fc460b70db8b29780626d88a8c")
VAULT = bytes.fromhex("a86fa4ce207070ba114100ec552ecfa5d0676e82dd53dc16d6d6aba2e04d20ea")

def u64(n):
    return n.to_bytes(8, "big")

def address(value):
    return int(value, 16).to_bytes(32, "big")

def state(values):
    vault, remaining, receipts, nonce0, nonce1, payee = values
    return u64(vault) + u64(remaining) + u64(receipts) + bytes([nonce0, nonce1]) + u64(payee)

def digest(data):
    out = bytearray(b"ranvier/qualification/fixture-alpha-effects/v1\0")
    out += bytes.fromhex(data["instance"]) + u64(data["epoch"]) + u64(data["height"])
    for field in ("batch_sha3", "outputs_sha3", "pre_root", "post_root"):
        out += bytes.fromhex(data[field])
    out += u64(len(data["effects"]))
    for e in data["effects"]:
        out += bytes.fromhex(e["signed_sha3"]) + bytes.fromhex(e["asset_bcs_sha3"])
        out += address(data["metadata"]) + FIXTURE + VAULT
        for field in ("owner", "agent", "sponsor", "payee"):
            out += address(e[field])
        for field in ("sequence", "nonce", "requested", "paid", "grant", "grant_total"):
            out += u64(e[field])
        out += bytes([e["status"]]) + u64(e["abort_code"])
        out += state(e["before"]) + state(e["after"])
    return hashlib.sha256(out).hexdigest()

if __name__ == "__main__":
    for name in ("full", "success", "abort"):
        data = json.loads((HERE / f"{name}.json").read_text())
        got = digest(data)
        if got != data["alpha_effects"]:
            raise ValueError(f"{name}: digest mismatch")
        print(f"{name}: {got}")
