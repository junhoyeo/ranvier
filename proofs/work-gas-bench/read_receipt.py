#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Decode the fixed local work-gas receipt; no proof or input authentication."""
import argparse
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--expected-input", type=Path, required=True)
    parser.add_argument("--expected-root", type=Path, required=True,
                        help="file containing the independently selected 32-byte root")
    parser.add_argument("--status", required=True, help="exact expected status, e.g. success")
    args = parser.parse_args()
    data = args.receipt.read_bytes()
    pos = 0

    def take(n):
        nonlocal pos
        if pos + n > len(data):
            raise ValueError("truncated receipt")
        result = data[pos:pos + n]
        pos += n
        return result

    def vector():
        size = shift = 0
        while True:
            value = take(1)[0]
            size |= (value & 127) << shift
            if not value & 128:
                break
            shift += 7
            if shift > 28:
                raise ValueError("invalid length")
        return take(size)

    def number():
        return int.from_bytes(take(8), "little")

    if take(8) != b"RVWORK01":
        raise ValueError("wrong receipt domain")
    root = take(32).hex()
    record = vector()
    status = vector().decode("utf-8")
    version, scale = number(), number()
    names = ("balance_internal", "execution_internal", "io_internal", "storage_fee")
    points = [dict(zip(names, (number() for _ in names))) for _ in range(3)]
    if pos != len(data):
        raise ValueError("trailing bytes")
    expected_root = args.expected_root.read_bytes()
    if len(expected_root) != 32 or root != expected_root.hex():
        raise ValueError("receipt root mismatch")
    if record != args.expected_input.read_bytes():
        raise ValueError("receipt input mismatch")
    if status != args.status:
        raise ValueError(f"unexpected status: {status}")
    def delta(a, b):
        return {"balance_spent_internal": a["balance_internal"] - b["balance_internal"],
                **{name: b[name] - a[name] for name in names[1:]}}
    print(json.dumps({"root": root, "input_hex": record.hex(), "status": status,
                      "gas_feature_version": version, "internal_per_external": scale,
                      "before": points[0], "after_load": points[1], "after_body": points[2],
                      "load_delta": delta(points[0], points[1]),
                      "body_delta": delta(points[1], points[2]),
                      "total_delta": delta(points[0], points[2])}, indent=2))


if __name__ == "__main__":
    main()
