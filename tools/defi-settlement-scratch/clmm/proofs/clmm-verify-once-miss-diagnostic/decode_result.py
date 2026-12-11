#!/usr/bin/env python3
"""Decode this diagnostic guest's BCS (Vec<u8>, Vec<[u8; 32]>)."""
import argparse
import hashlib
import json
from pathlib import Path

def uleb(data, pos):
    n = 0
    shift = 0
    start = pos
    while True:
        if pos >= len(data) or shift > 28:
            raise ValueError("invalid ULEB")
        b = data[pos]
        pos += 1
        n |= (b & 127) << shift
        if not b & 128:
            if pos - start > 1 and b == 0:
                raise ValueError("noncanonical ULEB")
            return n, pos
        shift += 7

def decode(data):
    length, pos = uleb(data, 0)
    end = pos + length
    if end > len(data):
        raise ValueError("truncated output")
    output = data[pos:end]
    count, pos = uleb(data, end)
    if count >= 4096 or pos + count * 32 != len(data):
        raise ValueError("invalid miss list")
    return output, [data[i:i+32].hex() for i in range(pos, len(data), 32)]

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("public", type=Path)
    p.add_argument("expected", type=Path)
    args = p.parse_args()
    output, misses = decode(args.public.read_bytes())
    expected = args.expected.read_bytes()
    if output != expected:
        raise SystemExit("full TransactionOutput vector differs")
    print(json.dumps({"output_sha256": hashlib.sha256(output).hexdigest(),
                      "output_bytes": len(output), "miss_count": len(misses),
                      "miss_hashes": misses}, indent=2))
