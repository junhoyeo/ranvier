#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify a downloaded proof against pinned keys using a disposable Anvil chain."""

import argparse
import json
import hashlib
import re
from pathlib import Path
import socket
import subprocess
import tempfile

from engine import PROFILE, USDC
from authorization import TERMS
from policy import (
    EVIDENCE_FILES,
    anvil_client,
    check,
    execution_settlement_receipt,
    policy_statement,
    run,
    verify_export,
)
from stack import rpc_ready, stop, wait_ready

KEYS = {
    "policy": "0x00d4ec2fc1f2f6ced747e63944892dbc782cd62a8dea6e9e0f3c4062c27cf31d",
    "execution": "0x00f8d064e9ea00246f46cb053e8a662eb640c71d23a083f734edd7a74d234ee8",
}


def statement(receipt, kind, program_key):
    if "event" in receipt:
        check(receipt["profile"] == PROFILE, "Unsupported archive profile")
        proof, event = receipt, receipt["event"]
        for name in ("txHash", "preRoot", "postRoot"):
            check(receipt[name] == event[name], "Archive and event disagree: " + name)
    else:
        proof = receipt["proofs"][kind]
        check(proof["kind"] == kind and proof["status"] == "proven", "A completed proof is required")
        event = {
            key: value
            for key, value in receipt.items()
            if key not in ("id", "proof", "proofs", "artifacts", "settlement")
        }
    check(event["ok"] is True and event["type"] == "swap", "Not a successful swap")
    check(proof["programKey"] == program_key, "Unexpected program key")
    values = bytes.fromhex(proof["publicValues"].removeprefix("0x"))
    seal = bytes.fromhex(proof["proofBytes"].removeprefix("0x"))
    check(len(seal) == 356, "Wrong Groth16 proof length")
    artifacts = receipt["artifacts"]
    check(set(artifacts) == set(EVIDENCE_FILES), "Incomplete artifact hashes")
    check(event["txHash"] == "0x" + artifacts["signed-transaction.bcs"], "Wrong signed transaction")
    if kind == "policy":
        check(values == policy_statement(event, artifacts), "The policy statement differs from the download")
    else:
        check(len(values) == 282 and values[:6] == b"RVAE\x01\x04", "Not a local RVAE receipt")
        before, after = event["before"], event["after"]
        for start, end, want in (
            (14, 46, event["preRoot"]),
            (46, 78, event["postRoot"]),
            (78, 110, event["txHash"]),
            (110, 142, artifacts["output.bcs"]),
            (174, 206, before["agent"]),
            (206, 226, before["owner"]),
        ):
            check(values[start:end].hex() == want.removeprefix("0x"), "Wrong execution identity")
        if before.get("vault"):
            check(before["vault"] == "0x" + values[142:174].hex(), "Wrong execution vault")
        check(0 <= before["slippageBps"] <= 500, "Invalid execution slippage")
        minimum = (event["amount"] * (10_000 - before["slippageBps"]) + 7_999_999) // 8_000_000
        for pos, num in (
            (226, event["executedAt"]),
            (234, before["epoch"]),
            (242, before["actionNonce"]),
            (250, event["amount"]),
            (258, event["output"]),
            (266, minimum),
            (274, after["used"] * USDC),
        ):
            check(int.from_bytes(values[pos : pos + 8], "big") == num, "Wrong execution value")
        check(
            before["usdc"] - after["usdc"] == event["amount"]
            and after["btc"] - before["btc"] == event["output"]
            and after["actionNonce"] == before["actionNonce"] + 1
            and (after["used"] - before["used"]) * USDC == event["amount"]
            and all(after[k] == before[k] for k in ("epoch", "agent", "owner", "slippageBps")),
            "Wrong execution ledger transition",
        )
    return values, seal, event["txHash"]


def verify_settlement(receipt, kind, key, rpc, market):
    """Check one historical settlement against an independently supplied Anvil deployment."""
    check(re.fullmatch(r"0x[0-9a-fA-F]{40}", market), "Invalid ledger address")
    values, seal, tx_hash = statement(receipt, kind, key)
    proof = receipt if "event" in receipt else receipt["proofs"][kind]
    event = receipt.get("event", receipt)
    record = proof["settlement"]
    check(
        record["status"] == "settled-local"
        and record["chainId"] == 31337
        and record["market"].lower() == market.lower(),
        "Wrong settlement deployment",
    )
    check(re.fullmatch(r"0x[0-9a-fA-F]{64}", record["txHash"]), "Invalid settlement transaction")
    anvil_client(rpc)  # enforce loopback Anvil 31337; no unlocked sends here
    mined = json.loads(run("cast", "rpc", "--rpc-url", rpc, "eth_getTransactionReceipt", record["txHash"]))
    check(
        mined
        and mined.get("transactionHash", "").lower() == record["txHash"].lower()
        and int(mined["status"], 0) == 1
        and mined["to"].lower() == market.lower(),
        "Settlement was not mined successfully on this ledger",
    )
    block = str(int(mined["blockNumber"], 0))
    if "block" in record:
        check(record["block"] == int(block), "Settlement record has another block")
    if "blockHash" in record:
        check(
            record["blockHash"].lower() == mined["blockHash"].lower(),
            "Settlement record has another block hash",
        )

    def call(address, signature, *args):
        return (
            run("cast", "call", "--rpc-url", rpc, "--block", block, address, signature, *args)
            .split()[0]
            .lower()
        )

    public = "0x" + values.hex()
    execution = kind == "execution"
    if execution:
        data = run("cast", "calldata", "settle(bytes,bytes)", public, "0x" + seal.hex())
        digest = "0x" + hashlib.sha256(values).hexdigest()
        binding = execution_settlement_receipt(mined, market, digest, event)
        if "executionEvent" in record:
            check(record["executionEvent"] == binding["executionEvent"], "Execution event reference differs")
        if "evidenceDigest" in proof:
            check(proof["evidenceDigest"] == digest, "Execution statement digest differs")
        if "reserve" in record:
            check(call(market, "reserve()(address)") == record["reserve"].lower(), "Reserve differs")
        check(
            call(market, "settledTransactions(bytes32)(bool)", tx_hash) == "true"
            and call(market, "lastPostRoot()(bytes32)") == event["postRoot"],
            "Wrong execution state",
        )
        registry = market
        identity = {
            "verifier": call(market, "verifier()(address)"),
            "operator": call(market, "operator()(address)"),
            "vaultId": call(market, "vaultId()(bytes32)"),
            "owner": call(market, "owner()(address)"),
            "agent": call(market, "agent()(bytes32)"),
            "programKey": call(market, "programKey()(bytes32)"),
        }
        check(
            identity["owner"] == event["before"]["owner"]
            and identity["agent"] == event["before"]["agent"]
            and identity["vaultId"] == "0x" + values[142:174].hex()
            and identity["programKey"] == key.lower(),
            "Wrong historical execution deployment identity",
        )
        for field in ("verifier", "operator", "vaultId"):
            if field in record:
                check(record[field].lower() == identity[field], "Settlement " + field + " differs")
        if "authorization" in record:
            verify_grant(record["authorization"], event["before"], market, rpc, call, int(block))
    else:
        data = run("cast", "calldata", "settle(bytes)", public)
        digest = "0x" + values[:32].hex()
        registry = call(market, "registry()(address)")
        check(
            call(registry, "commitments(bytes32)(bytes32)", digest)
            == "0x" + hashlib.sha256(values).hexdigest(),
            "Wrong policy commitment",
        )
    tx = json.loads(run("cast", "rpc", "--rpc-url", rpc, "eth_getTransactionByHash", record["txHash"]))
    check(
        tx
        and tx.get("hash", "").lower() == record["txHash"].lower()
        and tx["input"].lower() == data.lower()
        and int(tx["blockNumber"], 0) == int(block)
        and int(tx["value"], 0) == 0
        and int(tx["chainId"], 0) == 31337
        and tx["from"].lower() == mined["from"].lower()
        and tx["blockHash"].lower() == mined["blockHash"].lower()
        and tx["to"].lower() == market.lower()
        and (kind != "execution" or tx["from"].lower() == identity["operator"]),
        "Transaction calldata or block mismatch",
    )
    check(
        call(registry, "programKey()(bytes32)") == key
        and call(market, "settled(bytes32)(bool)", digest) == "true",
        "Wrong program or unsettled receipt",
    )
    for field in ("usdc", "btc", "actionNonce", "epoch", "used"):
        spent = field == "used" and execution
        getter = "spent" if spent else field
        value = int(call(market, getter + "()(uint64)"), 0)
        check(
            event["after"][field] * (USDC if spent else 1) == value
            and record["balances"][field] == event["after"][field],
            "Settlement mismatch: " + field,
        )
    return mined["blockHash"]


def verify_grant(grant, state, market, rpc, call, settlement_block):
    """Check the on-chain grant for this fill at its own historical settlement block."""
    check(
        grant["epoch"] == state["epoch"] == state["nonce"]
        and re.fullmatch("0x[0-9a-f]{64}", grant["txHash"])
        and re.fullmatch("0x[0-9a-f]{64}", grant["digest"]),
        "Invalid signed grant reference",
    )
    terms = [str(state[k]) for k in TERMS] + [str(state["epoch"] - 1)]
    check(
        call(market, "instance()(bytes32)") == state["instance"]
        and call(market, "owner()(address)") == state["owner"]
        and call(market, "agent()(bytes32)") == state["agent"]
        and call(market, "vaultId()(bytes32)") == state["vault"]
        and int(call(market, "authorizedEpoch()(uint64)"), 0) == state["epoch"]
        and call(market, "digestFor(uint64,uint64,uint64,uint64,uint64)(bytes32)", *terms)
        == call(market, "mandateDigest()(bytes32)")
        == grant["digest"],
        "Grant terms differ from the settlement ledger",
    )
    auth = json.loads(run("cast", "rpc", "--rpc-url", rpc, "eth_getTransactionReceipt", grant["txHash"]))
    topics = [
        run("cast", "keccak", "MandateAuthorized(uint64,bytes32)"),
        f"0x{state['epoch']:064x}",
        grant["digest"],
    ]
    check(
        auth
        and int(auth["status"], 0) == 1
        and auth["transactionHash"] == grant["txHash"]
        and auth["to"].lower() == market.lower()
        and int(auth["blockNumber"], 0) <= settlement_block
        and len(auth["logs"]) == 1
        and auth["logs"][0]["address"].lower() == market.lower()
        and auth["logs"][0]["topics"] == topics
        and auth["logs"][0]["data"] == "0x",
        "Unrelated mandate registration",
    )


def verify(receipt, kind="policy", expected_key=None):
    key = expected_key or KEYS[kind]
    values, seal, transaction = statement(receipt, kind, key)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with tempfile.TemporaryDirectory() as directory:
        out = Path(directory)
        (out / "public-values.bin").write_bytes(values)
        (out / "solidity-proof.bin").write_bytes(seal)
        process = subprocess.Popen(
            [
                "anvil",
                "--silent",
                "--no-cors",
                "--host",
                "127.0.0.1",
                "--chain-id",
                "31337",
                "--port",
                str(port),
            ]
        )
        try:
            wait_ready(process, lambda: rpc_ready(port), "Receipt verifier")
            rpc = f"http://127.0.0.1:{port}"
            _, _, _, deploy = anvil_client(rpc)
            verifier = deploy("SP1VerifierGroth16", "SP1Verifier")
            verify_export(rpc, verifier, key, out)
        finally:
            stop([process])
    return transaction


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--kind", choices=KEYS, default="policy")
    parser.add_argument(
        "--expected-key", help="Program key derived independently from your trusted guest ELF"
    )
    parser.add_argument("--rpc", help="Also read the settlement from this local Anvil network")
    parser.add_argument("--market", help="Expected ledger address from the operator deployment manifest")
    args = parser.parse_args()
    if bool(args.rpc) != bool(args.market):
        parser.error("Pass both --rpc and --market to check settlement")
    try:
        receipt = json.loads(args.receipt.read_text())
        tx_hash = verify(receipt, args.kind, args.expected_key)
        if args.rpc:
            block = verify_settlement(
                receipt, args.kind, args.expected_key or KEYS[args.kind], args.rpc, args.market
            )
            print(f"Matched settlement transaction and balances at local block {block}.")
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        parser.error(f"Receipt not verified: {error}")
    print(f"Verified SP1 {args.kind} statement for {tx_hash}; changed proof and public values rejected.")
