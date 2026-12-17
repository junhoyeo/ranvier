# SPDX-License-Identifier: AGPL-3.0-or-later
"""Assemble bounded RVNM inputs from the atomic native journal, never from a client."""

import hashlib
import json
from pathlib import Path
import struct
import subprocess

from engine import hexword, require
from native_engine import EVIDENCE, KINDS

BUILD_ID = b"e33e3c1b9e8c4780b488df66fed58ee990de8b16"
PREFIX = b"RVABAT01" + bytes([len(BUILD_ID)]) + BUILD_ID + b"\x04"
MAX_BATCH = 16


def uleb(n):
    header = bytearray()
    while n >= 128:
        header.append(128 | (n & 127))
        n >>= 7
    header.append(n)
    return bytes(header)


def raw(value, length=32):
    data = bytes.fromhex(value.removeprefix("0x"))
    require(len(data) == length, "Incorrect RVNM field width")
    return data


def inputs(conn, first, last, instance):
    """Match stored transaction, Move output and event; SP1 must independently derive these bytes."""
    count = last - first + 1
    require(1 <= count <= MAX_BATCH, "Invalid proof window")
    rows = conn.execute(
        "SELECT id,payload FROM events WHERE id BETWEEN ? AND ? ORDER BY id", (first, last)
    ).fetchall()
    require(len(rows) == count, "Missing ledger history")
    txs, entries, previous = [], [], None
    for event_id, payload in rows:
        event = json.loads(payload)
        files = dict(conn.execute("SELECT name,contents FROM inputs WHERE event=?", (event_id,)))
        require(set(files) == set(EVIDENCE), "Incomplete execution evidence")
        receipt = json.loads(files["receipt.json"])
        require(
            receipt["profile"] == "ranvier-native-market-v1"
            and all(receipt[key] == event[key] for key in ("ok", "txHash", "parentVersion", "executedAt"))
            and all(hexword(receipt[k]) == event[k] for k in ("preRoot", "postRoot")),
            "Wrong native receipt",
        )
        v = event["parentVersion"]
        if previous:
            require(
                v == previous["parentVersion"] + 1
                and previous["postRoot"] == event["preRoot"]
                and previous["executedAt"] <= event["executedAt"],
                "Non-contiguous proof window",
            )
        else:
            start = v
            parent = files["parent.bcs"]
            pre = raw(event["preRoot"])
        previous = event
        require(files["parent.bcs"][:16] == b"RVAPAR01" + struct.pack("<Q", v), "Wrong parent version")
        signed = files["signed-transaction.bcs"]
        require(hashlib.sha256(signed).digest() == raw(event["txHash"]), "Signed transaction changed")
        transaction = uleb(len(signed)) + signed
        require(
            files["batch.bcs"]
            == PREFIX + struct.pack("<Q", v) + raw(event["preRoot"]) + b"\x01" + transaction,
            "Noncanonical singleton batch",
        )
        txs.append(transaction)
        kind = KINDS[event["type"]] if event["ok"] else 0
        if kind:
            require(
                receipt["effect"]
                == dict(
                    kind=kind,
                    owner=event["owner"],
                    index=event["index"],
                    usdc=event["amount"],
                    btc=event["output"],
                    instance=instance,
                    timestamp=event["executedAt"],
                ),
                "Move effect differs from journal",
            )
        else:
            require("effect" not in receipt and receipt["code"].startswith("move_abort:"), "Invalid abort")
        entries.append(
            struct.pack(
                ">B20sQQQQ32s32s",
                kind,
                raw(event["owner"], 20),
                event["index"] if kind else 0,
                event["amount"] if kind else 0,
                event["output"] if kind else 0,
                event["executedAt"],
                raw(event["txHash"]),
                hashlib.sha256(files["output.bcs"]).digest(),
            )
        )
    require(any(r[0] for r in entries), "An abort needs a successful transition to bind the deployment")
    batch = PREFIX + struct.pack("<Q", start) + pre + uleb(count) + b"".join(txs)
    header = struct.pack(
        ">4sBBH32sQ32s32s", b"RVNM", 1, 4, count, raw(instance), start, pre, raw(previous["postRoot"])
    )
    return {
        "parent.bcs": parent,
        "batch.bcs": batch,
        "instance.bin": raw(instance),
        "expected.bin": header + b"".join(entries),
    }


def order_digest(values):
    count = int.from_bytes(values[6:8], "big")
    require(
        1 <= count <= MAX_BATCH and len(values) == 112 + count * 117 and values[:6] == b"RVNM\x01\x04",
        "Invalid RVNM proof statement",
    )
    return (
        "0x"
        + hashlib.sha256(b"".join(values[i + 53 : i + 85] for i in range(112, len(values), 117))).hexdigest()
    )


def materialize(directory: Path, frames):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name, content in frames.items():
        dest = directory / name
        if dest.exists():
            require(not dest.is_symlink() and dest.read_bytes() == content, "Sealed proof inputs changed")
        else:
            with dest.open("xb") as stream:
                stream.write(content)


def check_replay(binary, directory, public):
    run = subprocess.run(
        [binary, directory, directory],
        input='{"op":"native_replay"}',
        capture_output=True,
        text=True,
        timeout=300,
        check=True,
    )
    result = json.loads(run.stdout)
    count = int.from_bytes(public[6:8], "big")
    require(
        "error" not in result
        and result["count"] == count
        and result["version"] == int.from_bytes(public[40:48], "big")
        and raw(result["preRoot"]) == public[48:80]
        and raw(result["postRoot"]) == public[80:112],
        "Independent replay disagrees with the proof window",
    )
    for key, off in (("txHashes", 53), ("outputHashes", 85)):
        require(
            [raw(x) for x in result[key]]
            == [public[p + off : p + off + 32] for p in range(112, len(public), 117)],
            "Independent replay mismatch: " + key,
        )
    return result
