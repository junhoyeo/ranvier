"""Render a local tao_sponsored readback.json. No wallet, RPC, or signature checks.

Usage: python3 tools/render_tao_payment.py EXPORT_DIRECTORY/readback.json
This displays VM fixture observations. It is not an independent execution proof.
"""
import argparse
import json
import re
from pathlib import Path


def uint(value, bits=64):
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError(f"expected a u{bits} integer")
    return value


def units(raw, decimals):
    if decimals == 0:
        return str(raw)
    whole, fraction = divmod(raw, 10 ** decimals)
    return f"{whole}.{fraction:0{decimals}d}"


def render(report):
    if (uint(report["version"]), uint(report["chain_id"]), report["gas_type"],
        report["gas_metadata"], uint(report["gas_decimals"])) != (
            1, 79, "0x1::tao_coin::TaoCoin", "0xa", 9):
        raise ValueError("not a local Ranvier test TaoCoin readback")
    owner, agent, provider, sponsor = (report[k] for k in ("owner", "agent", "provider", "sponsor"))
    if not all(re.fullmatch(r"0x[0-9a-f]{1,64}", a) for a in (owner, agent, provider, sponsor)):
        raise ValueError("invalid fixture account address")
    if report["alpha_type"] != owner + "::fixture_alpha::Alpha":
        raise ValueError("not the represented Alpha fixture asset")
    spec, policy = report["execution_spec_id"], report["fee_policy_id"]
    if not all(re.fullmatch(r"[0-9a-f]{64}", digest) for digest in (spec, policy)):
        raise ValueError("invalid local profile identity")
    decimals = uint(report["alpha_decimals"], 8)
    lines = ["Ranvier local test payment readback (not a settlement proof)",
             f"Execution spec: {spec}", f"Fee policy: {policy}",
             f"Vault owner: {owner}", f"Transaction sender: {agent}", f"Provider: {provider}",
             f"Gas payer (sponsor): {sponsor}", f"Service asset: {report['alpha_type']} ({decimals} decimals)",
             f"Gas asset: {report['gas_type']} (9 decimals)"]
    for index, tx in enumerate(report["transactions"]):
        status = tx["status"]
        if status not in ("success", "kept_abort"):
            raise ValueError("unknown payment outcome")
        received = uint(tx["provider_alpha_raw"]) - uint(tx["provider_alpha_before_raw"])
        if received < 0 or (status == "kept_abort" and received != 0):
            raise ValueError("unexpected provider balance change")
        before, after = (uint(tx[k]) for k in ("sponsor_before_rao", "sponsor_after_rao"))
        fee = tx["net_fee_rao"]
        charged = uint(tx["gas_used"]) * uint(tx["gas_unit_price_rao"]) - uint(tx["storage_refund_rao"])
        if type(fee) is not int or before - after != fee or charged != fee:
            raise ValueError("sponsor debit does not match reported gas fee")
        lines.extend([f"Transaction {index}: {status}",
                      f"  Provider received: {units(received, decimals)} Alpha ({received} raw)",
                      f"  Net gas {'refund' if fee < 0 else 'fee'}: {abs(fee)} rao ({units(abs(fee), 9)} test TAO)",
                      f"  Gas payer balance: {before} -> {after} rao"])
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("readback", type=Path)
    args = parser.parse_args()
    try:
        print(render(json.loads(args.readback.read_text())))
    except (OSError, ValueError, TypeError, KeyError) as exc:
        parser.exit(1, f"invalid readback: {exc}\n")
