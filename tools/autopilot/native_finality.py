# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline GRANDPA authentication for already-mined RVNM anchor/submit calls.

Neither command broadcasts. `capture` only reads the identity-checked private
chain; `verify` consumes that immutable capture and an operator-supplied,
stored GRANDPA export through the narrow Frontier receipt verifier.
"""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from eth_abi import encode
from eth_utils import keccak

import rlp
from eth_account import Account
from finality import capture as capture_frontier
from native_receipts import Chain, call_data, check, load_artifact, raw, write_new
from native_settlement import ALITH
from verify_finalized_receipts import normalized_log

ROOT = Path(__file__).resolve().parents[2]
ESCROW = ROOT / "contracts/tao-proof/out/NativeStrategy.sol/NativeStrategy.json"
HEADER, RECORD = 112, 117


def _u16(v, off):
    return int.from_bytes(v[off : off + 2], "big")


def _u64(v, off):
    return int.from_bytes(v[off : off + 8], "big")


def _word(v, off):
    return v[off : off + 32]


def _hx(v):
    return "0x" + v.hex()


def _topic(signature):
    return _hx(keccak(text=signature))


def statement(values):
    check(
        len(values) >= HEADER and values[:4] == b"RVNM" and values[4] == 1 and values[5] == 4, "not RVNM v1"
    )
    count = _u16(values, 6)
    check(count and count <= 16 and len(values) == HEADER + count * RECORD, "invalid RVNM record length")
    return {
        "count": count,
        "instance": _word(values, 8),
        "startVersion": _u64(values, 40),
        "preRoot": _word(values, 48),
        "postRoot": _word(values, 80),
        "digest": hashlib.sha256(values).digest(),
        "orderDigest": hashlib.sha256(
            b"".join(_word(values, HEADER + i * RECORD + 53) for i in range(count))
        ).digest(),
        "records": [
            {
                "kind": values[HEADER + i * RECORD],
                "owner": values[HEADER + i * RECORD + 1 : HEADER + i * RECORD + 21],
                "index": _u64(values, HEADER + i * RECORD + 21),
                "usdc": _u64(values, HEADER + i * RECORD + 29),
                "btc": _u64(values, HEADER + i * RECORD + 37),
            }
            for i in range(count)
        ],
    }


def expected(contract, values, proof, mode, *, consumed=None, anchored_at=None, anchor_block=None, head=None):
    """`head` is the settled version and root that an anchor names. Without earlier batches in line it is where this
    batch starts."""
    s = statement(values)
    if mode == "anchor":
        check(anchored_at is not None and anchor_block is not None, "missing anchor block context")
        version, root = head or (s["startVersion"], s["preRoot"])
        check(
            version < s["startVersion"] or (version, root) == (s["startVersion"], s["preRoot"]),
            "anchor names a head this batch cannot build on",
        )
        data = call_data(contract, "anchor", [_hx(s["orderDigest"])])
        logs = [
            {
                "address": None,
                "topics": [
                    _topic("Anchored(bytes32,bytes32,uint64,uint64,uint64)"),
                    _hx(s["orderDigest"]),
                    _hx(root),
                ],
                "data": _hx(encode(["uint64", "uint64", "uint64"], [version, anchored_at, anchor_block])),
            }
        ]
    else:
        check(consumed is not None and 0 <= consumed < 2**64, "submit needs exact consumed deposit cursor")
        data = call_data(contract, "submit", [values, proof])
        logs = [
            {
                "address": None,
                "topics": [
                    _topic("Accepted(bytes32,bytes32,uint64,uint64)"),
                    _hx(s["digest"]),
                    _hx(s["postRoot"]),
                ],
                "data": _hx(encode(["uint64", "uint64"], [s["startVersion"] + s["count"], consumed])),
            }
        ]
        for record in s["records"]:
            if record["kind"] == 5:
                claim = hashlib.sha256(
                    b"ranvier/native-market/withdrawal/v1\0"
                    + s["instance"]
                    + record["owner"]
                    + record["index"].to_bytes(8, "big")
                ).digest()
                logs.append(
                    {
                        "address": None,
                        "topics": [
                            _topic("WithdrawalIssued(bytes32,address,uint64,uint64)"),
                            _hx(claim),
                            "0x" + "00" * 12 + record["owner"].hex(),
                        ],
                        "data": _hx(encode(["uint64", "uint64"], [record["usdc"], record["btc"]])),
                    }
                )
        logs.append(logs.pop(0))  # Accepted is emitted only after all withdrawals.
    return s, _hx(data), logs


def signed_intent(tx, identity, escrow, calldata):
    """Rebuild the development chain's EIP-155 legacy transaction, not just its RPC fields."""
    fields = ["nonce", "gasPrice", "gas", "to", "value", "input", "v", "r", "s"]
    payload = rlp.encode([raw(tx[k]) if k in ("to", "input") else int(tx[k], 16) for k in fields])
    check(
        int(tx["v"], 16) in (119, 120)
        and _hx(keccak(payload)) == identity
        and Account.recover_transaction(payload).lower() == ALITH.address.lower(),
        "Wrong signed chain-42 transaction",
    )
    check(
        tx["to"].lower() == escrow and tx["input"].lower() == calldata and int(tx["value"], 16) == 0,
        "Wrong signed escrow call",
    )


def capture(chain_dir, mined, output):
    check(not output.exists(), "Output already exists")
    output.mkdir(mode=0o700, parents=True)
    capture_frontier(chain_dir, mined, output / "capture.json")
    identity = json.loads(mined.read_text())["transactionHash"]
    tx = Chain(chain_dir).node.rpc("eth_getTransactionByHash", identity)
    write_new(output / "transaction.json", tx)


def verify(args):
    cap = json.loads((args.capture / "capture.json").read_text())
    tx = json.loads((args.capture / "transaction.json").read_text())
    checkpoint = json.loads((args.finality / "capture.json").read_text())
    receipt = json.loads(args.mined.read_text())
    identity = receipt["transactionHash"]
    check(
        cap["transaction_hash"] == identity and cap["allowed_transaction_hashes"] == [identity],
        "Transaction mismatch",
    )
    values = args.values.read_bytes()
    proof = args.proof.read_bytes() if args.proof else b""
    if args.mode == "submit":
        check(len(proof) == 356, "Supply the Solidity Groth16 proof for submit")
    check(not args.out.exists(), "Output already exists")
    args.out.mkdir(mode=0o700, parents=True)
    source = {
        **cap,
        "export": str((args.finality / "export.bin").resolve()),
        "finalized_hash": checkpoint["finalized_head"],
    }
    input_path = args.out / "input.json"
    write_new(input_path, source)
    actual = json.loads(subprocess.check_output([args.verifier, input_path], text=True, timeout=180))
    check(
        actual["status"] == 1
        and actual["transaction_hash"] == identity
        and actual["ethereum_block_hash"] == receipt["blockHash"]
        and actual["block_hash"] == cap["block_hash"],
        "GRANDPA receipt mismatch",
    )
    logs = [normalized_log(log) for log in actual["logs"]]
    stamp = head = None
    if args.mode == "anchor":
        check(len(logs) == 1, "Missing authenticated anchor")
        stamp = int.from_bytes(raw(logs[0]["data"])[32:64], "big")
        head = int.from_bytes(raw(logs[0]["data"])[:32], "big"), raw(logs[0]["topics"][2])
        times = [_u64(values, i + 45) for i in range(HEADER, len(values), RECORD)]
        check(
            times == sorted(times) and times and stamp - 600 <= times[0] <= times[-1] <= stamp,
            "Invalid order clock",
        )
    info, calldata, want = expected(
        load_artifact(ESCROW),
        values,
        proof,
        args.mode,
        consumed=args.consumed_deposits,
        anchored_at=stamp,
        anchor_block=int(receipt["blockNumber"], 16),
        head=head,
    )
    escrow = args.escrow.lower()
    signed_intent(tx, identity, escrow, calldata)
    for item in want:
        item["address"] = escrow
    check(logs == want, "Authenticated RVNM events mismatch")
    record = {
        "status": "verified-private",
        "mode": args.mode,
        "statementSha256": info["digest"].hex(),
        "transaction": identity,
        "checkpoint": checkpoint["finalized_head"],
        "receipt": actual,
    }
    write_new(args.out / "verified.json", record)
    print("Authenticated RVNM GRANDPA receipt and exact events:", identity)


def replay_example(verifier):
    """Authenticate the order commitment. The later proof is a separate call."""
    from tempfile import TemporaryDirectory
    from verify_archive import RUNTIME, expand, grandpa

    folder = ROOT / "docs/evidence/native-market"
    record = json.loads((folder / "anchor.json").read_text())
    wasm = RUNTIME.read_bytes()
    check(hashlib.sha256(wasm).hexdigest() == grandpa.SHA256, "Unexpected spec-498 runtime")
    export = (folder / "export.bin").read_bytes()
    history = grandpa.parse_export(export)
    check(
        history[0]["parent"] == grandpa.GENESIS
        and history[-1]["number"] == record["height"] == 2560
        and history[-1]["hash"]
        == record["checkpoint"]
        == "0xa997dddf05c53c3418a1c3c46ab7baab6ca289cdb7361590c0430f5719158fe1",
        "Unexpected checkpoint",
    )
    values = folder / "statement.bin"
    check(
        hashlib.sha256(values.read_bytes()).hexdigest()
        == record["statementSha256"]
        == "da2cd9516198845b9e083d6df040e9acd52d8af91fba89f3c177d28318dd0cb0"
        and _hx(statement(values.read_bytes())["orderDigest"]) == record["orderDigest"],
        "Wrong test vector",
    )
    check(
        record["escrow"] == "0x85b108660f47cadfab9e0503104c08c1c96e0da9"
        and record["mined"]["transactionHash"]
        == "0x4074433d1eb7675b2b4d36b345c6e0f178df8be40bbe0eba373b4d5bda575cfa",
        "Wrong anchor",
    )
    with TemporaryDirectory() as directory:
        tmp = Path(directory)
        capture = tmp / "capture"
        capture.mkdir()
        write_new(capture / "capture.json", expand(record, wasm))
        write_new(capture / "transaction.json", record["transaction"])
        write_new(tmp / "mined.json", record["mined"])
        write_new(tmp / "capture.json", {"finalized_head": record["checkpoint"]})
        (tmp / "export.bin").write_bytes(export)
        verify(
            argparse.Namespace(
                capture=capture,
                finality=tmp,
                mined=tmp / "mined.json",
                values=values,
                proof=None,
                mode="anchor",
                verifier=verifier,
                escrow=record["escrow"],
                consumed_deposits=None,
                out=tmp / "checked",
            )
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    example = commands.add_parser(
        "example", help="Authenticate the bundled development order commitment offline"
    )
    example.add_argument(
        "--verifier",
        type=Path,
        default=ROOT / "target/autopilot-frontier/debug/subtensor-frontier-receipt-qualification",
    )
    c = commands.add_parser("capture")
    c.add_argument("chain", type=Path)
    c.add_argument("mined", type=Path)
    c.add_argument("out", type=Path)
    v = commands.add_parser("verify")
    for name in ("mined", "capture", "finality", "values", "out"):
        v.add_argument(name, type=Path)
    v.add_argument("--mode", choices=("anchor", "submit"), required=True)
    v.add_argument("--escrow", required=True)
    v.add_argument("--proof", type=Path)
    v.add_argument("--consumed-deposits", type=int)
    v.add_argument("--verifier", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "example":
        replay_example(args.verifier)
    elif args.command == "capture":
        capture(args.chain.resolve(), args.mined, args.out)
    else:
        verify(args)


if __name__ == "__main__":
    main()
