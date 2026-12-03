# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
"""Run disposable TAO precision cases. No RPC URL, wallet or chain selector."""

import argparse
import hashlib
import json
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from eth_abi import decode, encode
from eth_account import Account
from eth_utils import keccak

IMAGE = "ghcr.io/raofoundation/subtensor-localnet@sha256:fbe5ff50a1e9ced01aaa39f53d9e4661612c333469caad6fe12717df15d29422"
BINARY = "/target/non-fast-runtime/release/node-subtensor"
SHA256 = "7521dae347c93a9d380c9216afc260ff7a272afd10331f734305c9eb95f04f1e"
CODE_HASH = "0x40d46b2ecf0242659b043822302ba9a9932ef7839bf65ef349706747c911121d"
# Public Frontier development fixture Alith, not a wallet read from the environment.
ALITH = Account.from_key(
    "0x5fb92d6e98884f76de468fa3f6278f8807c48bebc13595d45af5bdc4da702133"
)
MAPPING = "0x000000000000000000000000000000000000080C"
ROOT = Path(__file__).resolve().parents[1]
# Do not follow a remote Docker context or DOCKER_HOST on an operator's machine.
SOCKET = Path.home() / ".docker/run/docker.sock"
DOCKER = ["docker", "--host", f"unix://{SOCKET}"]


def check(condition, why):
    if not condition:
        raise ValueError(why)


def run(args, **kwargs):
    kwargs.setdefault("timeout", 20)
    return subprocess.check_output(args, text=True, **kwargs).strip()


def data(sig, *args):
    types = sig.split("(")[1][:-1].split(",") if args else []
    return "0x" + (keccak(text=sig)[:4] + encode(types, args)).hex()


class Node:
    def __init__(self, name):
        self.name = name
        self.ready = False
        self.rows = []

    def batch(self, calls):
        body = [{"jsonrpc": "2.0", "id": i, "method": method, "params": params}
                for i, (method, params) in enumerate(calls)]
        cmd = [*DOCKER, "exec", "-i", self.name, "curl", "-fsS", "--max-time", "15",
               "-H", "Content-Type:application/json", "--data", "@-", "http://127.0.0.1:9944"]
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        timer = threading.Timer(20, proc.kill)
        timer.start()
        try:
            proc.stdin.write(json.dumps(body).encode())
            proc.stdin.close()
            raw = proc.stdout.read(16_000_001)
            if len(raw) > 16_000_000:
                proc.kill()
                raise ValueError("RPC response exceeds 16 MB")
            rc = proc.wait(timeout=20)
            if rc != 0:
                raise subprocess.CalledProcessError(rc, cmd)
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        rows = json.loads(raw)
        check(isinstance(rows, list) and len(rows) == len(body), "RPC response count mismatch")
        check(all(isinstance(row, dict) and row.get("jsonrpc") == "2.0" for row in rows), "invalid RPC response")
        check(sorted(row.get("id") for row in rows) == list(range(len(body))), "RPC response IDs mismatch")
        return sorted(rows, key=lambda item: item["id"])

    def rpc(self, method, *args):
        (row,) = self.batch([(method, list(args))])
        check("result" in row, row)
        return row["result"]

    def tx(self, to, payload, success, label, value=0):
        check(self.ready, "unverified local runtime")
        request = {
            "from": ALITH.address,
            "data": payload,
            "value": hex(value),
            "gas": hex(10_000_000),
        }
        if to:
            request["to"] = to
        nonce = int(self.rpc("eth_getTransactionCount", ALITH.address, "latest"), 16)
        tx = dict(
            chainId=42,
            nonce=nonce,
            gas=10_000_000,
            gasPrice=20_000_000_000,
            data=payload,
            value=value,
        )
        if to:
            tx["to"] = to
        raw = ALITH.sign_transaction(tx).raw_transaction
        tx_hash = self.rpc("eth_sendRawTransaction", "0x" + raw.hex())
        block = self.rpc("engine_createBlock", False, True, None)
        for _ in range(100):
            receipt = self.rpc("eth_getTransactionReceipt", tx_hash)
            if receipt:
                break
            time.sleep(0.1)
        check(receipt is not None, (label, "missing receipt", tx_hash, block))
        self.rows.append(
            dict(
                label=label,
                substrate_block=block["hash"],
                tx=tx_hash,
                status=receipt["status"],
                gas=int(receipt["gasUsed"], 16),
                evm_block=receipt["blockHash"],
                input_value=value,
            )
        )
        if int(receipt["status"], 16) != int(success):
            simulation = self.batch(
                [("eth_call", [request, hex(int(receipt["blockNumber"], 16) - 1)])]
            )
            raise ValueError((label, receipt, simulation))
        return receipt

    def get(self, to, sig, args, types):
        value = self.rpc("eth_call", {"to": to, "data": data(sig, *args)}, "latest")
        return decode(types, bytes.fromhex(value[2:]))
