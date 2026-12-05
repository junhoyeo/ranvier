#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Create one deterministic BCS record for the local hash-native diagnostic."""
import argparse
import hashlib
from pathlib import Path


def length(n):
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    return bytes(out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("iterations", type=int)
    parser.add_argument("size", type=int)
    parser.add_argument("--wrong-expected", action="store_true")
    args = parser.parse_args()
    if not 0 <= args.iterations <= 100 or not 0 <= args.size <= 4096:
        parser.error("diagnostic cap exceeded")
    data = bytes(i % 256 for i in range(args.size))
    result = data
    for _ in range(args.iterations):
        result = hashlib.sha3_256(result).digest()
    if args.wrong_expected:
        result = (bytes([result[0] ^ 1]) + result[1:]) if result else b"\x00"
    record = (args.iterations.to_bytes(8, "little") + length(len(data)) + data
              + length(len(result)) + result)
    with args.output.open("xb") as file:
        file.write(record)


if __name__ == "__main__":
    main()
