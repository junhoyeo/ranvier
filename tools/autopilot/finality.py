# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Capture a private proof receipt and check it against a stored GRANDPA export."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from eth_abi import encode

from native_receipts import (
    BOARD,
    KEYS,
    Chain,
    call_data,
    check,
    keccak,
    load_artifact,
    raw,
    statement,
    write_new,
)
from verify_finalized_payout import block, frontier, rpc_proof, CODE_KEY, PENDING_KEY, RECEIPTS_KEY
from verify_finalized_receipts import normalized_log, submitted_intent
from market_code import verify_code
from market_state import verify_state


def verify_market(witnesses, registration, settlement, archive, receipts, trie_verifier):
    """Bind storage and deployed programs to both authenticated Frontier receipts."""
    args = registration, settlement, archive, receipts, trie_verifier
    balances = verify_state(witnesses["state"], *args)
    code = verify_code(witnesses["code"], *args)
    return {
        "registryStateRoot": receipts["registry"]["state_root"],
        "marketStateRoot": receipts["market"]["state_root"],
        "codeSha256": code,
        "balances": balances["balances"],
        "makerBalances": balances["makerBalances"],
    }


def capture(directory, mined, output):
    node = Chain(directory).node
    receipt = json.loads(mined.read_text())
    tx = receipt["transactionHash"]
    check(
        receipt == node.rpc("eth_getTransactionReceipt", tx) and int(receipt["status"], 16) == 1,
        "Missing successful receipt",
    )
    height = int(receipt["blockNumber"], 16)
    target, header, scale = block(node, height)
    parent = header["header"]["parentHash"]
    evm, hashes = frontier(header["header"])
    check(
        hashes == [tx] and evm == receipt["blockHash"] and len(header["extrinsics"]) == 3,
        "Expected a single signed Frontier call",
    )
    doc = {
        "block_hash": target,
        "header_scale": "0x" + scale.hex(),
        "extrinsic_index": 2,
        "extrinsic_scale": header["extrinsics"][2],
        "transaction_hash": tx,
        "allowed_transaction_hashes": [tx],
        "receipt_proof": rpc_proof(node, RECEIPTS_KEY, target)["result"],
    }
    for stage, at in (("parent", parent), ("target", target)):
        for name, key in (("code", CODE_KEY), ("pending", PENDING_KEY)):
            doc[stage + "_" + name + "_proof"] = rpc_proof(node, key, at)["result"]
    write_new(output, doc)
    print(f"Captured private receipt at substrate block {height} ({target}). Not yet verified.")


def authenticate(args, *, expected_checkpoint=None):
    receipt = json.loads(args.mined.read_text())
    capture = json.loads(args.capture.read_text())
    checkpoint = json.loads((args.finality / "capture.json").read_text())
    if expected_checkpoint is not None:
        check(checkpoint["finalized_head"] == expected_checkpoint, "Unexpected finality checkpoint")
    identity = receipt["transactionHash"]
    target = (args.market or args.registry).lower()
    check(
        capture["transaction_hash"] == identity and capture["allowed_transaction_hashes"] == [identity],
        "Unexpected transaction list",
    )
    archive = json.loads(args.archive.read_text())
    key = raw(KEYS[args.kind])
    values, proof, _ = statement(archive, args.kind, KEYS[args.kind])
    if args.market:
        from native_market import MARKET

        method = "settlePolicy" if args.kind == "policy" else "settleExecution"
        data = call_data(load_artifact(MARKET), method, [values])
    else:
        data = call_data(load_artifact(BOARD), "record", [key, values, proof])
    submitted_intent(
        args.mined,
        {"hash": identity, "to": target, "input": "0x" + data.hex()},
        {"calldata": "0x" + data.hex()},
        target,
    )
    expected = {
        "address": target,
        "topics": [
            "0x" + item.hex()
            for item in (
                keccak(text="Verified(bytes32,bytes32,bytes32)"),
                key,
                values[:32] if args.kind == "policy" else values[78:110],
                hashlib.sha256(values).digest(),
            )
        ],
        "data": "0x",
    }
    if args.market:
        event = archive.get("event", archive)
        expected["topics"] = [
            "0x" + keccak(text="Settled(bytes32,bytes32,uint64,uint64)").hex(),
            *expected["topics"][2:],
        ]
        expected["data"] = "0x" + encode(["uint64", "uint64"], [event["amount"], event["output"]]).hex()
    check(not args.out.exists(), "Output already exists")
    args.out.mkdir(mode=0o700, parents=True)
    path = args.out / "input.json"
    write_new(
        path,
        {
            **capture,
            "export": str((args.finality / "export.bin").resolve()),
            "finalized_hash": checkpoint["finalized_head"],
        },
    )
    actual = json.loads(subprocess.check_output([args.verifier, path], text=True, timeout=180))
    check(
        actual["status"] == 1
        and actual["transaction_hash"] == identity
        and actual["ethereum_block_hash"] == receipt["blockHash"]
        and actual["block_hash"] == capture["block_hash"],
        "Wrong finalized transaction",
    )
    check([normalized_log(log) for log in actual["logs"]] == [expected], "Unexpected authenticated logs")
    write_new(
        args.out / "verified.json",
        {"receipt": actual, "checkpoint": checkpoint["finalized_head"], "kind": args.kind},
    )
    print("Authenticated private GRANDPA receipt and exact event:", identity)
    return actual


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    collect = commands.add_parser("capture")
    for name in ("chain", "mined", "output"):
        collect.add_argument(name, type=Path)
    audit = commands.add_parser("verify")
    for name in ("mined", "archive", "capture", "finality", "out"):
        audit.add_argument(name, type=Path)
    target = audit.add_mutually_exclusive_group(required=True)
    target.add_argument("--registry")
    target.add_argument("--market")
    audit.add_argument("--kind", choices=KEYS, required=True)
    audit.add_argument("--verifier", required=True, type=Path)
    args = parser.parse_args()
    if args.command == "capture":
        capture(args.chain.resolve(), args.mined, args.output)
    else:
        authenticate(args)
