#!/usr/bin/env python3
"""Build a diagnostic-only expected byte vector from independent native JSON."""
import json
import sys
from pathlib import Path

def be(n, k):
    return int(n).to_bytes(k, "big")

def payload(j):
    b = bytearray(b"ranvier/chain184-native-facts/v3\0")
    for k in ["signed_sha3", "outputs_sha3", "pre_root", "post_root"]:
        b.extend(bytes.fromhex(j[k]))
    b.extend(be(7, 8)); b.extend(be(j["post_version"], 8)); b.extend(be(len(j["fees"]), 8))
    for fee in j["fees"]:
        for key in ["gas_used", "gas_unit_price", "storage_fee", "storage_refund"]:
            b.extend(be(fee[key], 8))
        for key in ["fee_transfer", "non_storage_fee"]:
            b.extend(be(fee[key], 16))
        for group in ["slot", "bytes"]:
            for key in ["added_rao", "removed_rao"]:
                b.extend(be(fee["principal"][group][key], 16))
    for state in j["payment_states"]:
        for key in ["vault", "grant_remaining", "receipts"]:
            b.extend(be(state[key], 8))
        b.extend(bytes([int(state["nonce0_used"]), int(state["nonce1_used"])]))
        b.extend(be(state["provider_balance"], 8))
    for supply in j["tao_supply"]:
        for key in ["total", "coin", "fungible"]:
            value = supply[key]
            b.extend(bytes([int(value is not None)]))
            if value is not None: b.extend(be(value, 16))
    for key in ["payer_balances", "holding_balances"]:
        for value in j[key]: b.extend(be(value, 8))
    b.extend(be(j["new_withdrawal_obligations"], 8))
    b.extend(be(j["new_withdrawal_rao"], 16))
    b.extend(bytes.fromhex(j["direct_outbox_root"]))
    for key in ["new_refundable_principal_rao", "holding_inflow_rao", "non_storage_remainder_rao"]:
        b.extend(be(j[key], 16))
    for value in j["alpha_total_supply"]:
        b.extend(bytes([int(value is not None)]))
        if value is not None: b.extend(be(value, 16))
    b.extend(be(len(j["alpha_effect_rows"]), 8))
    for row in j["alpha_effect_rows"]: b.extend(bytes.fromhex(row))
    return bytes(b)

if __name__ == "__main__":
    if len(sys.argv) != 3: raise SystemExit("usage: native_fact_vector.py NATIVE.json NEW_FACTS.bin")
    data = payload(json.loads(Path(sys.argv[1]).read_text()))
    with Path(sys.argv[2]).open("xb") as out: out.write(data)
