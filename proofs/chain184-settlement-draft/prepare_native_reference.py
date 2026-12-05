#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build diagnostic public bytes from a separate native VM reference, never guest output.

Context and clock observations are caller-supplied. Nothing here authenticates a
publication, predecessor, program key, or root.
"""
import hashlib
import json
import sys
from pathlib import Path
import encode


def alpha_row(encoded):
    b = bytes.fromhex(encoded)
    if len(b) != 413:
        raise ValueError("wrong native Alpha row size")
    i = 0
    def take(n):
        nonlocal i
        v = b[i:i+n]
        i += n
        return v
    def number(n):
        return int.from_bytes(take(n), "big")
    row = {k: take(32).hex() for k in ("signed_sha3", "asset_type_bcs_sha3", "metadata", "fixture_module_sha3", "vault_module_sha3", "owner", "agent", "sponsor", "payee")}
    row.update({k: number(8) for k in ("sequence", "nonce", "requested", "paid", "grant_id", "grant_total")})
    row["status"] = number(1)
    row["abort_code"] = number(8)
    def state():
        result = {k: number(8) for k in ("vault", "grant_remaining", "receipts")}
        for k in ("nonce0_used", "nonce1_used"):
            v = number(1)
            if v not in (0, 1): raise ValueError("invalid boolean")
            result[k] = bool(v)
        result["payee_balance"] = number(8)
        return result
    row["before"] = state()
    row["after"] = state()
    if i != len(b) or encode.alpha_row(row) != b:
        raise ValueError("Alpha row did not roundtrip")
    return row


def main():
    if len(sys.argv) != 8:
        raise SystemExit("usage: prepare_native_reference.py CONTEXT_JSON CLOCK_JSON NATIVE_JSON OUTPUTS_BCS ENVELOPE_BCS NEW_CONTEXT_BCS NEW_EXPECTED_PUBLIC")
    _, context_file, clock_file, native_file, outputs_file, envelope_file, context_out, expected_out = sys.argv
    c = json.loads(Path(context_file).read_text())
    clock = json.loads(Path(clock_file).read_text())
    native = json.loads(Path(native_file).read_text())
    outputs = Path(outputs_file).read_bytes()
    envelope = Path(envelope_file).read_bytes()
    if not native["diagnostic_only"] or hashlib.sha3_256(outputs).hexdigest() != native["outputs_sha3"]:
        raise ValueError("native output hash mismatch")
    obs = dict(clock)
    obs.update(pre_root=native["pre_root"], post_root=native["post_root"], post_version=native["post_version"],
        outputs_bcs=outputs.hex(), alpha_effects=[alpha_row(r) for r in native["alpha_effect_rows"]],
        pre_supply=native["tao_supply"][0]["total"], post_supply=native["tao_supply"][-1]["total"],
        holding_before=native["holding_balances"][0], holding_after=native["holding_balances"][-1],
        holding_inflow_rao=native["holding_inflow_rao"])
    context = encode.context_bcs(c["context"], c["publication"])
    expected = encode.from_observations(c["context"], c["publication"], obs, envelope)
    # Compute both before creating either; refuse overwrite.
    for path in (context_out, expected_out):
        if Path(path).exists(): raise FileExistsError(path)
    with open(context_out, "xb") as f: f.write(context)
    with open(expected_out, "xb") as f: f.write(expected)
    print("diagnostic only; context and expected bytes are not authenticated")

if __name__ == "__main__":
    main()
