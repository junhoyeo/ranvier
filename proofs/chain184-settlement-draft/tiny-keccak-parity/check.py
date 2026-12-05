#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare SP1 SHA3/SHAKE stream against the standard Python hashlib."""
import hashlib
import pathlib
import sys

if len(sys.argv) != 2:
    raise SystemExit("usage: check.py GUEST_PUBLIC_STREAM")
actual = pathlib.Path(sys.argv[1]).read_bytes()
buf = bytes((i * 73 + 19) % 256 for i in range(1040))
lengths = [0,1,7,8,9,31,32,63,64,71,72,73,103,104,105,127,135,136,137,
           143,144,145,167,168,169,255,256,257,271,272,273,287,288,289,335,336,337,
           511,512,1024]
steps = [1,7,8,31,135,2048]
expected = bytearray()
for offset in range(8):
    for length in lengths:
        data = buf[offset:offset + length]
        digest = (hashlib.sha3_224(data).digest() + hashlib.sha3_256(data).digest()
                  + hashlib.sha3_384(data).digest() + hashlib.sha3_512(data).digest()
                  + hashlib.shake_128(data).digest(32))
        for _ in steps:
            expected.extend(digest)
if len(actual) != len(expected):
    raise SystemExit(f"wrong length: {len(actual)} != {len(expected)}")
if actual != expected:
    index = next(i for i, (left, right) in enumerate(zip(actual, expected)) if left != right)
    raise SystemExit(f"digest mismatch at byte {index}: guest={actual[index]} python={expected[index]}")
print(f"matched {len(lengths) * len(steps) * 8} cases, {len(actual)} digest bytes")
