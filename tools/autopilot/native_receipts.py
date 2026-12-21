# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Record a real lab proof on an isolated Subtensor node without touching a rollup or funds."""

import argparse
import hashlib
import json
from pathlib import Path
import sys
import time
import fcntl
import os

from eth_abi import encode
from eth_utils import keccak

from verify import KEYS, statement, verify
from engine import ROOT
from policy import check
from native_queue import publish_jobs, publish_fleet, publisher_lock
from proof_worker import atomic_json

sys.path.insert(0, str(ROOT / "tools/recursive-integration"))
from native_settlement import Chain, call_data, load_artifact, raw, write_new as write_new  # noqa: E402

BASE = ROOT / "contracts/tao-proof"
VERIFIER = BASE / "out-native-326/v6.1.0-498/SP1VerifierGroth16.sol/SP1Verifier.json"
BOARD = BASE / "out/AutopilotNativeReceipts.sol/AutopilotNativeReceipts.json"


def checked_verifier(chain, address):
    expected = raw(load_artifact(VERIFIER)["deployedBytecode"]["object"])
    check(
        expected and raw(chain.node.rpc("eth_getCode", address, "latest")) == expected,
        "Unexpected runtime-498 verifier code",
    )


def deploy(directory, deployment):
    chain = Chain(directory)
    deployment.mkdir(mode=0o700, parents=True, exist_ok=False)
    verifier = load_artifact(VERIFIER)
    board = load_artifact(BOARD)
    vr = chain.send(raw(verifier["bytecode"]["object"]), deployment / "verifier.json")
    address = vr["contractAddress"]
    checked_verifier(chain, address)
    print("Verified SP1 verifier deployment:", address, flush=True)
    payload = raw(board["bytecode"]["object"]) + encode(["address"], [address])
    receipt = chain.send(payload, deployment / "board.json")
    contract = receipt["contractAddress"]
    check(chain.call(contract, board, "verifier")[0].lower() == address.lower(), "Wrong verifier")
    for kind, key in KEYS.items():
        check(chain.call(contract, board, kind.upper())[0] == raw(key), "Wrong program key")
    print("Verified receipt registry:", contract, flush=True)


def checked_board(chain, deployment, kind):
    board = load_artifact(BOARD)
    receipt = json.loads((deployment / "board.json").read_text())
    observed = chain.node.rpc("eth_getTransactionReceipt", receipt["transactionHash"])
    check(observed == receipt and int(observed["status"], 16) == 1, "Wrong deployment receipt")
    contract = observed["contractAddress"]
    verifier = chain.call(contract, board, "verifier")[0]
    checked_verifier(chain, verifier)
    creation = chain.node.rpc("eth_getTransactionByHash", receipt["transactionHash"])
    check(
        raw(creation["input"]) == raw(board["bytecode"]["object"]) + encode(["address"], [verifier]),
        "Unexpected registry deployment payload",
    )
    key = raw(KEYS[kind])
    check(chain.call(contract, board, kind.upper())[0] == key, "Wrong program key")
    return board, contract, verifier, key


def record(directory, deployment, archive, kind, output):
    # Independently verify the proof before spending even private development gas.
    transaction = verify(archive, kind)
    values, seal, _ = statement(archive, kind, KEYS[kind])
    chain = Chain(directory)
    board, contract, verifier, key = checked_board(chain, deployment, kind)
    identifier = values[:32] if kind == "policy" else values[78:110]
    digest = hashlib.sha256(values).digest()
    check(
        chain.call(contract, board, "statements", [identifier])[0] == bytes(32),
        "Statement already registered",
    )
    request = call_data(board, "record", [key, values, seal])
    result = chain.send(request, output, to=contract)
    check(chain.call(contract, board, "statements", [identifier])[0] == digest, "Statement readback mismatch")
    topics = [keccak(text="Verified(bytes32,bytes32,bytes32)"), key, identifier, digest]
    check(
        any(
            log["address"].lower() == contract.lower() and [raw(v) for v in log["topics"]] == topics
            for log in result["logs"]
        ),
        "Missing Verified event",
    )
    summary = dict(
        status="included-private",
        chainId=42,
        runtime=498,
        kind=kind,
        transaction=transaction,
        verifier=verifier,
        registry=contract,
        programKey=KEYS[kind],
        id="0x" + identifier.hex(),
        statementSha256=digest.hex(),
        blockHash=result["blockHash"],
        block=int(result["blockNumber"], 16),
        txHash=result["transactionHash"],
        gasUsed=int(result["gasUsed"], 16),
    )
    atomic_json(output.with_suffix(".included.json"), summary)
    print(json.dumps(summary, indent=2))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("deploy", "record", "worker"):
        cmd = actions.add_parser(name)
        cmd.add_argument("chain", type=Path)
        cmd.add_argument("deployment", type=Path)
        if name == "worker":
            cmd.add_argument("data", type=Path)
            cmd.add_argument("--kind", choices=KEYS, required=True)
            cmd.add_argument("--once", action="store_true")
            cmd.add_argument("--fleet", action="store_true", help="Serve isolated wallet ledgers in turn")
            cmd.add_argument(
                "--settle-market",
                action="store_true",
                help="Apply recorded swaps to a private synthetic ledger",
            )
        if name == "record":
            cmd.add_argument("receipt", type=Path)
            cmd.add_argument("output", type=Path)
            cmd.add_argument("--kind", choices=KEYS, required=True)
    args = parser.parse_args()
    directory = args.chain.resolve(strict=True)
    if args.action == "worker":
        check(not args.data.is_symlink(), "Refusing linked data directory")
        data = args.data.resolve(strict=True)
        check(args.fleet == (data / "vaults").is_dir(), "Choose --fleet only for wallet gateways")
        operation = publish_fleet if args.fleet else publish_jobs
        checked_board(Chain(directory), args.deployment, args.kind)
        with (data / "native-receipts.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            while True:
                failed = operation(
                    directory,
                    args.deployment,
                    data,
                    args.kind == "execution",
                    settle_market=args.settle_market,
                )
                if args.once:
                    raise SystemExit(1 if failed else 0)
                time.sleep(5)
    else:
        with publisher_lock(directory):
            if args.action == "deploy":
                deploy(directory, args.deployment)
            else:
                record(
                    directory, args.deployment, json.loads(args.receipt.read_text()), args.kind, args.output
                )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
