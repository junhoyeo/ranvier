#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Archive a completed fixed-supply Anvil reserve lifecycle without sending a transaction.

The input proof stays public.  The tool first verifies its execution settlement,
then reads the bound reserve and token logs from a loopback Anvil node.  Its JSON
output deliberately contains only public addresses, transaction/block references,
amounts and the proof identifiers needed to re-run the check.
"""

import argparse
import json
from pathlib import Path
import re
import subprocess

from policy import anvil_client, check, run
from verify import KEYS, verify_settlement

ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")
HASH = re.compile(r"0x[0-9a-fA-F]{64}")
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
EVENTS = {
    "ownerFunding": "0x78a45b03f9a73629b7cb459612210a0277facd291f0ca072b5175ca2226a07d6",
    "makerFunding": "0xda99543b17b1fb37b852ac12a6b78a94b79f89e24ffb827f1296e576d9ded85a",
    "ownerExit": "0x8395ef43df7575faf0ad54ce7348b044d8984b360927914c4075b526d6c4afc7",
    "makerExit": "0x8af11953d49706cc7394a607ae21649bee065deec9318922071fedebf93380f6",
}


def _address(value, label):
    check(isinstance(value, str) and ADDRESS.fullmatch(value), "Invalid " + label)
    return value.lower()


def _hash(value, label):
    check(isinstance(value, str) and HASH.fullmatch(value), "Invalid " + label)
    return value.lower()


def _uint(call, address, method, *args):
    return int(call(address, method, *args), 0)


def _address_call(call, address, method, *args):
    return _address(call(address, method, *args), method)


def _bool(call, address, method):
    value = call(address, method)
    check(value in ("true", "false"), "Invalid bool from " + method)
    return value == "true"


def _topic_address(topic, label):
    check(isinstance(topic, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", topic), "Invalid " + label)
    check(topic[2:26] == "0" * 24, "Invalid " + label)
    return _address("0x" + topic[-40:], label)


def _log_uint(data, label):
    check(isinstance(data, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", data), "Invalid " + label)
    return int(data, 16)


def _receipt(rpc, tx_hash, label, sender=None, target=None, selector=None):
    tx_hash = _hash(tx_hash, label + " transaction")
    receipt = json.loads(run("cast", "rpc", "--rpc-url", rpc, "eth_getTransactionReceipt", tx_hash))
    check(receipt and receipt.get("transactionHash", "").lower() == tx_hash, "Missing " + label + " receipt")
    check(int(receipt.get("status", "0x0"), 0) == 1, label + " reverted")
    tx = json.loads(run("cast", "rpc", "--rpc-url", rpc, "eth_getTransactionByHash", tx_hash))
    check(tx and tx.get("hash", "").lower() == tx_hash, "Missing " + label + " transaction")
    check(tx.get("blockHash") == receipt.get("blockHash"), label + " block hash mismatch")
    if selector:
        check(
            tx["from"].lower() == sender
            and tx["to"].lower() == target
            and tx["input"] == selector
            and int(tx["value"], 0) == 0,
            "Wrong " + label + " call",
        )
    for log in receipt["logs"]:
        check(
            not log.get("removed")
            and all(log[k] == receipt[k] for k in ("blockHash", "blockNumber", "transactionHash")),
            "Log is not from the mined transaction",
        )
    return receipt


def _event(receipt, reserve, topic, label, *, topics=0, data_words=0):
    logs = [
        log
        for log in receipt.get("logs", [])
        if log.get("address", "").lower() == reserve
        and log.get("topics")
        and log["topics"][0].lower() == topic
    ]
    check(len(logs) == 1, "Expected one " + label + " event")
    log = logs[0]
    check(len(log.get("topics", [])) == topics + 1, "Wrong " + label + " topics")
    check(len(log.get("data", "")) == 2 + 64 * data_words, "Wrong " + label + " data")
    return log


def _transfer(receipt, token, sender, recipient, amount, label):
    logs = [
        log
        for log in receipt.get("logs", [])
        if log.get("address", "").lower() == token
        and log.get("topics")
        and log["topics"][0].lower() == TRANSFER
    ]
    matching = []
    for log in logs:
        if len(log.get("topics", [])) != 3 or len(log.get("data", "")) != 66:
            continue
        if (
            _topic_address(log["topics"][1], label + " sender") == sender
            and _topic_address(log["topics"][2], label + " recipient") == recipient
            and _log_uint(log["data"], label + " amount") == amount
        ):
            matching.append(log)
    check(len(matching) == 1, "Expected one " + label + " transfer")


def _ref(receipt):
    return {
        "transaction": _hash(receipt["transactionHash"], "receipt transaction"),
        "block": int(receipt["blockNumber"], 0),
        "blockHash": _hash(receipt["blockHash"], "receipt block hash"),
    }


def archive(receipt, rpc, reserve):
    """Verify the proof settlement and a fully completed reserve lifecycle.

    `receipt` is a public execution receipt exported by the gateway; `reserve`
    is the expected immutable reserve address shown to the wallet owner.
    """
    reserve = _address(reserve, "reserve")
    _, call, _, _ = anvil_client(rpc)
    proof = receipt.get("proofs", {}).get("execution", receipt)
    check(proof.get("kind") == "execution", "An execution proof is required")
    settlement = proof.get("settlement")
    check(isinstance(settlement, dict), "Missing execution settlement")
    market = _address(settlement.get("market"), "execution ledger")
    verify_settlement(receipt, "execution", KEYS["execution"], rpc, market)
    event = receipt.get("event", receipt)
    before, after = event["before"], event["after"]
    owner = _address(before["owner"], "proof owner")
    maker = _address_call(call, reserve, "maker()(address)")
    usdc = _address_call(call, reserve, "usdc()(address)")
    btc = _address_call(call, reserve, "btc()(address)")
    execution = _address_call(call, reserve, "execution()(address)")
    check(execution == market, "Reserve is bound to another execution ledger")
    check(_address_call(call, reserve, "owner()(address)") == owner, "Reserve owner differs from proof")
    check(_address_call(call, execution, "reserve()(address)") == reserve, "Execution is not mutually bound")
    check(_address_call(call, execution, "owner()(address)") == owner, "Execution owner differs from proof")
    check(call(execution, "programKey()(bytes32)") == KEYS["execution"], "Wrong execution program")
    # AutopilotExecution's token counters are uint64; the reserve has the actual ERC-20 balances.
    check(
        _uint(call, execution, "usdc()(uint64)") == after["usdc"]
        and _uint(call, execution, "btc()(uint64)") == after["btc"],
        "Execution balances differ from proof",
    )
    owner_deposit_usdc = _uint(call, reserve, "OWNER_USDC_DEPOSIT()(uint256)")
    owner_deposit_btc = _uint(call, reserve, "OWNER_BTC_DEPOSIT()(uint256)")
    maker_deposit_btc = _uint(call, reserve, "makerBtcLiquidity()(uint256)")
    check(
        (owner_deposit_usdc, owner_deposit_btc, maker_deposit_btc) == (20_000_000_000, 6_000_000, 30_000_000),
        "Wrong fixed deposits",
    )
    check(
        call(execution, "lastPostRoot()(bytes32)") == event["postRoot"], "Supply the final fill before exit"
    )
    check(
        _bool(call, reserve, "ownerFunded()(bool)") and _bool(call, reserve, "makerFunded()(bool)"),
        "Reserve was not fully funded",
    )
    check(_bool(call, execution, "frozen()(bool)"), "Execution is not frozen")
    check(
        _bool(call, reserve, "ownerExited()(bool)") and _bool(call, reserve, "makerExited()(bool)"),
        "Both exits are required",
    )
    check(
        _uint(call, reserve, "ownerUsdcClaim()(uint256)") == after["usdc"]
        and _uint(call, reserve, "ownerBtcClaim()(uint256)") == after["btc"],
        "Stored owner claims differ from proof",
    )

    def history(topic, label, account, selector):
        logs = json.loads(
            run(
                "cast",
                "rpc",
                "--rpc-url",
                rpc,
                "eth_getLogs",
                json.dumps({"address": reserve, "topics": [topic], "fromBlock": "0x0", "toBlock": "latest"}),
            )
        )
        check(len(logs) == 1, "Expected one historical " + label + " event")
        receipt = _receipt(rpc, logs[0]["transactionHash"], label, account, reserve, selector)
        check(logs[0] in receipt["logs"], "Lifecycle log differs from receipt")
        return receipt

    owner_fund = history(EVENTS["ownerFunding"], "owner funding", owner, "0x735fb8e0")
    maker_fund = history(EVENTS["makerFunding"], "maker funding", maker, "0x8a004241")
    owner_exit = history(EVENTS["ownerExit"], "owner exit", owner, "0x45287caf")
    maker_exit = history(EVENTS["makerExit"], "maker exit", maker, "0xbee891d5")
    fund = _event(owner_fund, reserve, EVENTS["ownerFunding"], "owner funding", topics=1)
    check(_topic_address(fund["topics"][1], "owner funding owner") == owner, "Wrong owner funding recipient")
    fund = _event(maker_fund, reserve, EVENTS["makerFunding"], "maker funding", topics=1, data_words=1)
    check(
        _topic_address(fund["topics"][1], "maker funding maker") == maker
        and _log_uint(fund["data"], "maker funding amount") == maker_deposit_btc,
        "Wrong maker funding event",
    )
    exit_log = _event(owner_exit, reserve, EVENTS["ownerExit"], "owner exit", topics=1, data_words=2)
    check(
        _topic_address(exit_log["topics"][1], "owner exit owner") == owner
        and _log_uint(exit_log["data"][:66], "owner USDC claim") == after["usdc"]
        and _log_uint("0x" + exit_log["data"][66:], "owner BTC claim") == after["btc"],
        "Wrong owner exit event",
    )
    exit_log = _event(maker_exit, reserve, EVENTS["makerExit"], "maker exit", topics=1, data_words=2)
    maker_usdc = owner_deposit_usdc - after["usdc"]
    maker_btc = owner_deposit_btc + maker_deposit_btc - after["btc"]
    check(
        _topic_address(exit_log["topics"][1], "maker exit maker") == maker
        and _log_uint(exit_log["data"][:66], "maker USDC claim") == maker_usdc
        and _log_uint("0x" + exit_log["data"][66:], "maker BTC claim") == maker_btc,
        "Wrong maker exit event",
    )
    check(
        _uint(call, reserve, "makerUsdcClaim()(uint256)") == maker_usdc
        and _uint(call, reserve, "makerBtcClaim()(uint256)") == maker_btc,
        "Stored maker claims differ from the remainder",
    )
    _transfer(owner_fund, usdc, owner, reserve, owner_deposit_usdc, "owner USDC deposit")
    _transfer(owner_fund, btc, owner, reserve, owner_deposit_btc, "owner BTC deposit")
    _transfer(maker_fund, btc, maker, reserve, maker_deposit_btc, "maker BTC deposit")
    _transfer(owner_exit, usdc, reserve, owner, after["usdc"], "owner USDC exit")
    _transfer(owner_exit, btc, reserve, owner, after["btc"], "owner BTC exit")
    _transfer(maker_exit, usdc, reserve, maker, maker_usdc, "maker USDC exit")
    _transfer(maker_exit, btc, reserve, maker, maker_btc, "maker BTC exit")
    check(_uint(call, usdc, "balanceOf(address)(uint256)", reserve) == 0, "USDC remains in reserve")
    check(_uint(call, btc, "balanceOf(address)(uint256)", reserve) == 0, "BTC remains in reserve")
    check(_uint(call, usdc, "totalSupply()(uint256)") == owner_deposit_usdc, "Wrong USDC supply")
    check(
        _uint(call, btc, "totalSupply()(uint256)") == owner_deposit_btc + maker_deposit_btc,
        "Wrong BTC supply",
    )
    check(
        _uint(call, usdc, "balanceOf(address)(uint256)", owner) == after["usdc"]
        and _uint(call, usdc, "balanceOf(address)(uint256)", maker) == maker_usdc
        and _uint(call, btc, "balanceOf(address)(uint256)", owner) == after["btc"]
        and _uint(call, btc, "balanceOf(address)(uint256)", maker) == maker_btc,
        "Final token ownership differs from claims",
    )
    return {
        "version": 1,
        "profile": "anvil-fixed-supply-test-reserve",
        "chainId": 31337,
        "proof": {"transaction": _hash(event["txHash"], "Move transaction"), "programKey": KEYS["execution"]},
        "execution": {
            "address": execution,
            "settlement": _ref(_receipt(rpc, settlement["txHash"], "settlement")),
        },
        "reserve": reserve,
        "owner": owner,
        "maker": maker,
        "tokens": {"usdc": usdc, "btc": btc},
        "lifecycle": {
            "ownerFunding": {**_ref(owner_fund), "usdc": owner_deposit_usdc, "btc": owner_deposit_btc},
            "makerFunding": {**_ref(maker_fund), "btc": maker_deposit_btc},
            "ownerExit": {**_ref(owner_exit), "usdc": after["usdc"], "btc": after["btc"]},
            "makerExit": {**_ref(maker_exit), "usdc": maker_usdc, "btc": maker_btc},
        },
        "supply": {
            "usdc": owner_deposit_usdc,
            "btc": owner_deposit_btc + maker_deposit_btc,
            "reserve": {"usdc": 0, "btc": 0},
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path, help="Public execution receipt JSON")
    parser.add_argument("--rpc", required=True, help="Loopback Anvil RPC URL")
    parser.add_argument("--reserve", required=True, help="Expected immutable reserve address")
    parser.add_argument("--output", type=Path, help="Write compact public JSON instead of stdout")
    args = parser.parse_args()
    try:
        report = archive(json.loads(args.receipt.read_text()), args.rpc, args.reserve)
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.error("Lifecycle not verified: " + str(error))
    encoded = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(encoded)
    else:
        print(encoded, end="")


if __name__ == "__main__":
    main()
