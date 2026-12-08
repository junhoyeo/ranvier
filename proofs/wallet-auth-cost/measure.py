#!/usr/bin/env python3
"""Run the wallet-auth-cost guest on a typed-action vector in each mode.

usage: measure.py RUNNER GUEST.elf GOLDEN.json MODULE_ADDRESS_HEX NEW_SCRATCH_DIR

RUNNER is proofs/execute-host's ranvier-guest-execute (SP1 executor, no
prover). The expected digest and wallet address come from the ethers vector,
not from the guest. Prints one JSON line per mode with the executor clock.
"""
import json
import re
import subprocess
import sys
from pathlib import Path


def word(kind, value):
    if kind == "bytes32":
        raw = bytes.fromhex(value[2:])
        assert len(raw) == 32
        return raw
    if kind == "address":
        raw = bytes.fromhex(value[2:])
        assert len(raw) == 20
        return bytes(12) + raw
    assert kind.startswith("uint")
    return int(value).to_bytes(32, "big")


def string(raw):
    return len(raw).to_bytes(2, "little") + raw


def record(mode, vector, module):
    (name, fields), = vector["types"].items()
    message = vector["message"]
    body = bytes([mode]) + bytes.fromhex(vector["signature"][2:]) + bytes.fromhex(vector["digest"][2:])
    body += int(vector["domain"]["chainId"]).to_bytes(32, "big")
    body += bytes.fromhex(message["instanceId"][2:]) + module
    body += string(vector["domain"]["name"].encode())
    body += string(f"{name}({','.join(f['type'] + ' ' + f['name'] for f in fields)})".encode())
    for field in fields:
        value = message[field["name"]]
        if field["type"] == "string":
            body += b"\x01" + string(value.encode())
        else:
            body += b"\x00" + word(field["type"], value)
    return body


def main():
    runner, elf, golden, module, scratch = sys.argv[1:]
    vector = json.loads(Path(golden).read_text())
    module = int(module, 16).to_bytes(32, "big")
    scratch = Path(scratch)
    scratch.mkdir(parents=True)
    digest = bytes.fromhex(vector["digest"][2:])
    wallet = bytes.fromhex(vector["message"]["wallet"][2:])
    strings = sum(f["type"] == "string" for f in next(iter(vector["types"].values())))
    clocks = {}
    for mode, label in [(0, "io_only"), (1, "hash_only"), (2, "recover_only"), (3, "hash_and_recover")]:
        source = scratch / f"{label}.input"
        public = scratch / f"{label}.public"
        source.write_bytes(record(mode, vector, module))
        run = subprocess.run([runner, elf, public, source], capture_output=True, text=True, timeout=600)
        if run.returncode:
            raise SystemExit(f"{label}: {run.stderr[-800:]}")
        clock = int(re.search(r"global_clk=(\d+)", run.stderr).group(1))
        out = public.read_bytes()
        # Independent expectations: ethers' digest and the signing wallet.
        assert out[:32] == digest, f"{label}: digest"
        assert out[32:] == (wallet if mode & 2 else bytes(20)), f"{label}: address"
        clocks[label] = clock
        print(json.dumps({"mode": label, "global_clk": clock}))
    base = clocks["io_only"]
    print(json.dumps({
        "keccak256_calls": 9 + strings,
        "hashing": clocks["hash_only"] - base,
        "recover_and_address": clocks["recover_only"] - base,
        "both": clocks["hash_and_recover"] - base,
    }))


if __name__ == "__main__":
    main()
