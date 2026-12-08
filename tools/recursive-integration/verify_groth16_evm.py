#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify actual exported SP1 proof bytes on a loopback EVM and reject mutations."""
import argparse
import ipaddress
import json
from pathlib import Path
import subprocess
import urllib.parse


def local_rpc(value):
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme not in ("http", "https") or parsed.username or parsed.password:
        raise argparse.ArgumentTypeError("expected a loopback HTTP RPC URL")
    try:
        valid = parsed.hostname == "localhost" or ipaddress.ip_address(parsed.hostname).is_loopback
    except ValueError:
        valid = False
    if not valid:
        raise argparse.ArgumentTypeError("only loopback RPCs are permitted")
    return value


def bytes32(value):
    try:
        raw = bytes.fromhex(value.removeprefix("0x"))
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected a hexadecimal verification key") from error
    if len(raw) != 32:
        raise argparse.ArgumentTypeError("verification key must contain 32 bytes")
    return "0x" + raw.hex()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc", required=True, type=local_rpc)
    parser.add_argument("--verifier", required=True, help="Already deployed actual SP1 v6.1 verifier")
    parser.add_argument("--vkey", required=True, type=bytes32)
    parser.add_argument("--public-values", required=True, type=Path)
    parser.add_argument("--proof", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--cast", default="cast")
    args = parser.parse_args()
    if args.receipt.exists():
        parser.error("receipt must not already exist")
    values = args.public_values.read_bytes()
    proof = args.proof.read_bytes()
    if not values or len(proof) < 5:
        parser.error("expected nonempty public values and exported Solidity proof bytes")
    # Keep the verifier selector untouched in the negative proof control.
    bad_proof = bytearray(proof)
    bad_proof[-1] ^= 1
    bad_values = bytearray(values)
    bad_values[-1] ^= 1
    cases = [("valid", values, proof, True),
             ("changed-public-values", bad_values, proof, False),
             ("changed-proof", values, bad_proof, False)]
    results = []
    for name, public, candidate, expected in cases:
        command = [args.cast, "call", "--rpc-url", args.rpc, args.verifier,
                   "verifyProof(bytes32,bytes,bytes)", args.vkey,
                   "0x" + public.hex(), "0x" + candidate.hex()]
        run = subprocess.run(command, capture_output=True, text=True, timeout=60)
        success = run.returncode == 0
        # A transport/CLI failure is not evidence of cryptographic rejection.
        error = run.stderr.lower()
        reverted = ("execution reverted" in error
                    or "vm exception while processing transaction: revert" in error)
        passed = success if expected else (not success and reverted)
        results.append({"case": name, "exit_code": run.returncode,
                        "expected_success": expected, "passed": passed,
                        "stdout": run.stdout.strip(), "stderr": run.stderr.strip()})
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    with args.receipt.open("x") as file:
        json.dump({"rpc": args.rpc, "verifier": args.verifier,
                   "vkey": args.vkey, "cases": results}, file, indent=2)
        file.write("\n")
    print(json.dumps(results, indent=2))
    if not all(case["passed"] for case in results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
