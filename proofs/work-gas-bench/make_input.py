#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Create a deterministic, independently calculated work-gas input record."""
import argparse
import hashlib
from pathlib import Path


def length(n):
    result = bytearray()
    while n >= 128:
        result.append((n & 127) | 128)
        n >>= 7
    result.append(n)
    return bytes(result)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("mode", choices=["arithmetic", "vector", "sha3"])
    parser.add_argument("count", type=int)
    parser.add_argument("budget", type=int)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--size", type=int, default=0)
    parser.add_argument("--wrong-expected", action="store_true")
    args = parser.parse_args()
    if not 0 <= args.count <= 1_000_000 or not 0 < args.budget <= 2_000_000:
        parser.error("diagnostic count or budget cap exceeded")
    if not 0 <= args.seed < 2**64 or not 0 <= args.size <= 4096:
        parser.error("seed or size cap exceeded")
    mode = {"arithmetic": 0, "vector": 1, "sha3": 2}[args.mode]
    value = args.seed % 1_000_000_007
    total = 0
    data = bytes(i % 256 for i in range(args.size)) if mode == 2 else b""
    expected_bytes = data
    expected_num = 0
    if mode == 0:
        for _ in range(args.count):
            value = (value * 3 + 1 if value % 2 == 0 else value * 5 + 7) % 1_000_000_007
        expected_num = value
    elif mode == 1:
        for _ in range(args.count):
            value = (value * 3 + 1) % 1_000_000_007
            total = (total + value) % 1_000_000_007
        expected_num = total
    else:
        for _ in range(args.count):
            expected_bytes = hashlib.sha3_256(expected_bytes).digest()
    if args.wrong_expected:
        if mode == 2:
            expected_bytes = (bytes([expected_bytes[0] ^ 1]) + expected_bytes[1:]) if expected_bytes else b"\0"
        else:
            expected_num ^= 1
    fields = [args.count, args.budget, 0 if mode == 2 else args.seed, expected_num]
    record = bytes([mode]) + b"".join(x.to_bytes(8, "little") for x in fields)
    record += length(len(data)) + data + length(len(expected_bytes)) + expected_bytes
    with args.output.open("xb") as file:
        file.write(record)


if __name__ == "__main__":
    main()
