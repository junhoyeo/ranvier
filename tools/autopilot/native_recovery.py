# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only terminal-rights manifest for a NativeStrategy escrow.

This tool does not need the gateway database, deployment journal, or a signer.
It reads the immutable roster directly from the escrow and writes the exact
fixed-recipient claims that are currently reachable at one canonical block.
"""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/autopilot"))
sys.path.insert(0, str(ROOT / "tools/recursive-integration"))

from native_escrow import (  # noqa: E402
    _Anvil,
    _chain,
    _chain_rpc,
    _artifact,
    _require,
    decode,
    raw,
    call_data,
    abi_type,
    function,
)


def manifest(*, rpc=None, chain=None, escrow, instance, output=None):
    """Build a no-secret, no-send recovery plan from chain state only."""
    c = _chain(rpc, chain)
    contract = _artifact("NativeStrategy")
    token = _artifact("NativeStrategyTestToken")
    chain_id = 31337 if isinstance(c, _Anvil) else 42
    address = escrow
    block = _chain_rpc(c, "eth_getBlockByNumber", "latest", False)
    _require(block and block["hash"], "missing canonical block")

    def call(target, abi, method, args=()):
        result = _chain_rpc(
            c, "eth_call", {"to": target, "data": "0x" + call_data(abi, method, args).hex()}, block["number"]
        )
        return decode([abi_type(o) for o in function(abi, method)["outputs"]], raw(result))

    _require(
        call(address, contract, "instance")[0] == bytes.fromhex(instance.removeprefix("0x")),
        "pinned instance mismatch",
    )
    frozen = call(address, contract, "frozen")[0]
    maker = call(address, contract, "maker")[0]
    usdc_token = call(address, contract, "usdcToken")[0]
    btc_token = call(address, contract, "btcToken")[0]
    deposits = call(address, contract, "depositCount")[0]
    consumed = call(address, contract, "consumedDepositCount")[0]
    reserve = {"usdc": call(address, contract, "makerUsdc")[0], "btc": call(address, contract, "makerBtc")[0]}
    liability = reserve.copy()
    rows = []
    for slot in range(call(address, contract, "ownerCount")[0]):
        owner = call(address, contract, "ownerAt", [slot])[0]
        free = call(address, contract, "balances", [owner])
        pending = call(address, contract, "claimable", [owner])
        withdrawal = []
        for i in range(call(address, contract, "withdrawalNonceCount", [owner])[0]):
            nonce = call(address, contract, "withdrawalNonceAt", [owner, i])[0]
            claim_id = call(address, contract, "withdrawalClaimId", [owner, nonce])[0]
            usdc, btc, paid = call(address, contract, "withdrawalClaims", [claim_id])
            if not paid:
                withdrawal.append(
                    {
                        "kind": "issued_withdrawal",
                        "who_can_call": owner,
                        "recipient": owner,
                        "nonce": nonce,
                        "claimId": "0x" + claim_id.hex(),
                        "usdc": usdc,
                        "btc": btc,
                    }
                )
        for ix, asset in enumerate(("usdc", "btc")):
            _require(sum(w[asset] for w in withdrawal) == pending[ix], "Issued withdrawal index mismatch")
            liability[asset] += free[ix] + pending[ix]
        if frozen and owner.lower() != maker.lower() and not free[2] and (free[0] or free[1]):
            withdrawal.append(
                {
                    "kind": "frozen_free_balance",
                    "who_can_call": owner,
                    "recipient": owner,
                    "usdc": free[0],
                    "btc": free[1],
                }
            )
        rows.append(
            {
                "owner": owner,
                "settled": {"usdc": free[0], "btc": free[1]},
                "pendingClaims": {"usdc": pending[0], "btc": pending[1]},
                "rights": withdrawal,
            }
        )
    refunds = []
    unconsumed = []
    for index in range(consumed + 1, deposits + 1):
        owner, usdc, btc, refunded = call(address, contract, "deposits", [index])
        if not refunded:
            liability["usdc"] += usdc
            liability["btc"] += btc
            unconsumed.append({"owner": owner, "depositId": index, "usdc": usdc, "btc": btc})
            if frozen:
                refunds.append(
                    {
                        "kind": "unconsumed_deposit_refund",
                        "who_can_call": owner,
                        "recipient": owner,
                        "depositId": index,
                        "usdc": usdc,
                        "btc": btc,
                    }
                )
    maker_right = None
    if frozen and not call(address, contract, "makerClaimed")[0]:
        usdc, btc = reserve["usdc"], reserve["btc"]
        if usdc or btc:
            maker_right = {
                "kind": "maker_residual",
                "who_can_call": maker,
                "recipient": maker,
                "usdc": usdc,
                "btc": btc,
            }
    result = {
        "chainId": chain_id,
        "escrow": address,
        "instance": instance,
        "block": int(block["number"], 16),
        "blockHash": block["hash"],
        "timestamp": int(block["timestamp"], 16),
        "frozen": frozen,
        "freezeEligibleAt": min(
            call(address, contract, "lastAcceptedAt")[0] + call(address, contract, "inactivityDelay")[0],
            (
                call(address, contract, "recoveryRequestedAt")[0]
                + call(address, contract, "inactivityDelay")[0]
            )
            if call(address, contract, "recoveryRequestedAt")[0]
            else 2**64 - 1,
        ),
        "tokens": {"usdc": usdc_token, "btc": btc_token},
        "deposits": {"count": deposits, "consumed": consumed},
        "owners": rows,
        "refunds": refunds,
        "makerResidual": maker_right,
        "inventory": reserve,
        "unconsumed": unconsumed,
        "liabilities": liability,
        "custody": {
            "usdc": call(usdc_token, token, "balanceOf", [address])[0],
            "btc": call(btc_token, token, "balanceOf", [address])[0],
        },
    }
    _require(
        _chain_rpc(c, "eth_getBlockByNumber", block["number"], False)["hash"] == block["hash"],
        "Block reorganized; retry recovery query",
    )
    result["surplus"] = {k: result["custody"][k] - v for k, v in liability.items()}
    _require(min(result["surplus"].values()) >= 0, "Custody is below outstanding rights")
    if output:
        _require(not output.exists(), "output already exists")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--rpc")
    target.add_argument("--chain", type=Path)
    parser.add_argument("--escrow", required=True)
    parser.add_argument("--instance", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    manifest(rpc=args.rpc, chain=args.chain, escrow=args.escrow, instance=args.instance, output=args.out)


if __name__ == "__main__":
    main()
