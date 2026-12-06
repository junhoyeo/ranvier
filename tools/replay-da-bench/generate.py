#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate legacy chain184 BCS frame size controls; NOT executable v3 batches."""
import argparse
import hashlib
import json
from pathlib import Path


def uleb(value):
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def read_len(data, offset):
    start = offset
    value = 0
    shift = 0
    while True:
        if offset >= len(data) or shift >= 35:
            raise ValueError("invalid BCS length")
        byte = data[offset]
        offset += 1
        value |= (byte & 127) << shift
        if byte < 128:
            break
        shift += 7
    if data[start:offset] != uleb(value):
        raise ValueError("noncanonical BCS length")
    return value, offset


def parse(data):
    if data[:8] != b"RVLBAT01":
        raise ValueError("wrong legacy frame")
    identity_size, offset = read_len(data, 8)
    offset += identity_size + 1 + 8 + 32  # identity, chain, version, root
    count_at = offset
    count, offset = read_len(data, offset)
    transactions = []
    for _ in range(count):
        size, offset = read_len(data, offset)
        end = offset + size
        if end > len(data):
            raise ValueError("truncated transaction")
        transactions.append(data[offset:end])
        offset = end
    if offset != len(data):
        raise ValueError("trailing bytes")
    return data[:count_at], transactions


def encode(prefix, transactions):
    return prefix + uleb(len(transactions)) + b"".join(uleb(len(t)) + t for t in transactions)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="fixtures/chain184-payment-envelope/payment.bcs")
    parser.add_argument("output", type=Path, help="new output directory")
    args = parser.parse_args()
    source = args.source.read_bytes()
    expected = "11aed0c66e10160caee6a143cfe17a976c94026d3147718376e9da3d6907b8a6"
    if hashlib.sha3_256(source).hexdigest() != expected:
        raise ValueError("unexpected canonical source fixture")
    prefix, transactions = parse(source)
    if len(transactions) != 2 or encode(prefix, transactions) != source:
        raise ValueError("source frame mismatch")
    args.output.mkdir(parents=True, exist_ok=False)
    records = []
    for nominal, count in ((1024, 2), (10240, 23), (102400, 234)):
        batch = [transactions[i % 2] for i in range(count)]
        encoded = encode(prefix, batch)
        if parse(encoded) != (prefix, batch):
            raise ValueError("outer frame roundtrip failed")
        name = f"legacy-batch-{nominal}.bcs"
        (args.output / name).write_bytes(encoded)
        records.append(dict(file=name, nominal_bytes=nominal, actual_bytes=len(encoded),
                            transaction_count=count, sha256=hashlib.sha256(encoded).hexdigest(),
                            sha3_256=hashlib.sha3_256(encoded).hexdigest()))
    manifest = {"format": "legacy RVLBAT01 outer BCS, NOT v3", "source_sha3_256": expected,
                "validity": "outer framing roundtripped only; reused signed fixture transaction bytes; larger vectors repeat sequence numbers and are not valid executable batches; signatures not reverified", "records": records}
    print(json.dumps(manifest, indent=2))
    (args.output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    main()
