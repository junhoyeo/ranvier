#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent fixed-width v3 aggregation vectors; no Rust or Solidity calls."""

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VK = [0x01020304, 0x11223344, 0x55667788, 0x19AABBCC,
      0x5DEEFF00, 0x0BADF00D, 0x6EEDBEEF, 0x5EADBEEF]
ALPHA = bytes.fromhex("62a55f8885b504f931cde06ce0d7a89bcbeb7312aa25022c052acaf7cf337fa7")


def number(value, width):
    return value.to_bytes(width, "big")


def digest(data):
    return hashlib.sha256(data).digest()


def domain(name):
    return f"ranvier/v3/{name}/v1".encode() + b"\0"


def boundary():
    # count, digest, cumulative, supply, withdrawals, refunds, fees, escrow, refund.
    return number(0, 8) + bytes(32) + b"".join(
        number(value, 16) for value in [0, 100, 0, 0, 0, 0, 0]
    )


def child(index, predecessor):
    first = index == 0
    t = {
        "height": 41 + index, "predecessor": predecessor,
        "pre_root": number(2 if first else 3, 32),
        "post_root": number(3 if first else 6, 32),
        "pre_version": 17 if first else 19, "post_version": 19 if first else 22,
        "input_count": 4 if first else 5, "kept_count": 2 if first else 3,
        "outputs": number(1100 + index, 32), "da": number(1200 + index, 32),
        "forced_from": 10 if first else 13, "forced_to": 13 if first else 18,
        "forced_acc": number(4 if first else 7, 32),
        "outbox_count": 1 if first else 0,
        "outbox_root": number(5 if first else 0, 32),
        "gas": 41 if first else 47, "cost": 43 if first else 53,
    }
    t["bytes"] = b"".join([
        domain("transition"), number(42, 32), bytes.fromhex("11" * 20),
        bytes.fromhex("22" * 20), number(1000, 32), number(1001, 32),
        predecessor, number(t["height"], 8), number(7, 8), b"\0",
        t["pre_root"], number(t["pre_version"], 8), t["post_root"],
        number(t["post_version"], 8), number(t["input_count"], 8),
        number(t["kept_count"], 8), t["outputs"], t["da"],
        number(t["forced_from"], 32), number(t["forced_to"], 32),
        number(900, 32), t["forced_acc"], boundary(), boundary(),
        number(t["outbox_count"], 8), t["outbox_root"], ALPHA,
        number(t["gas"], 16), number(t["cost"], 16),
    ])
    assert len(t["bytes"]) == 906
    t["digest"] = digest(t["bytes"])
    return t


def outputs():
    a = child(0, number(1, 32))
    b = child(1, a["digest"])
    rows = [a, b]
    vk_bytes = b"".join(number(word, 4) for word in VK)
    count = number(len(rows), 8)

    def fold(name, descriptor, prefix=b""):
        return digest(domain("aggregate/" + name) + prefix + count + b"".join(
            number(index, 8) + descriptor(row) for index, row in enumerate(rows)
        ))

    folds = {
        "children": fold("children", lambda t: t["digest"], vk_bytes),
        "outboxes": fold("outboxes", lambda t: number(t["height"], 8)
                         + number(t["outbox_count"], 8) + t["outbox_root"]),
        "da": fold("da", lambda t: number(t["height"], 8) + t["da"]),
        "outputs": fold("outputs", lambda t: t["outputs"]),
        "alpha_effects": fold("alpha-effects", lambda t: ALPHA),
        "forced_checkpoints": fold("forced-checkpoints", lambda t:
                                   number(t["forced_to"], 32) + t["forced_acc"]),
    }
    aggregate = b"".join([
        domain("aggregate"), vk_bytes, count, number(42, 32),
        bytes.fromhex("11" * 20), bytes.fromhex("22" * 20), number(1000, 32),
        number(1001, 32), number(7, 8), b"\0", a["predecessor"],
        number(a["height"], 8), number(b["height"], 8), b["digest"],
        a["pre_root"], number(a["pre_version"], 8), b["post_root"],
        number(b["post_version"], 8), number(9, 8), number(5, 8),
        number(88, 16), number(96, 16), number(10, 32), number(18, 32),
        number(900, 32), b["forced_acc"], boundary(), boundary(), *folds.values(),
    ])
    assert len(aggregate) == 1041
    metadata = {
        "scope": "Synthetic composition only; not executed or proven Move transitions.",
        "child_vk_words": VK,
        "child_sha256": [t["digest"].hex() for t in rows],
        "aggregate_sha256": digest(aggregate).hex(),
        "aggregate_length": len(aggregate),
        "folds": {name: value.hex() for name, value in folds.items()},
    }
    return {
        "fixtures/v3-aggregate/child-0.bin": a["bytes"],
        "fixtures/v3-aggregate/child-1.bin": b["bytes"],
        "fixtures/v3-aggregate/aggregate.bin": aggregate,
        "fixtures/v3-aggregate/metadata.json": (json.dumps(metadata, indent=2) + "\n").encode(),
        "contracts/tao-proof/test/vectors/v3-aggregate.bin": aggregate,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    for name, data in outputs().items():
        path = ROOT / name
        if args.check:
            if not path.exists() or path.read_bytes() != data:
                raise SystemExit(f"vector differs: {name}")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    print("v3 aggregate independent vectors " + ("verified" if args.check else "generated"))


if __name__ == "__main__":
    main()
