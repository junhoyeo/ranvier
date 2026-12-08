#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent fixed-width reference vector, not a valid settlement proof."""
import argparse
import hashlib
from pathlib import Path


def repeated(value: int, length: int) -> bytes:
    return bytes([value]) * length


def boundary(base: int) -> bytes:
    return repeated(base, 8) + repeated(base + 1, 32) + b"".join(
        repeated(base + i, 16) for i in range(2, 9)
    )


def vector() -> bytes:
    encoded = b"ranvier/v3/transition/v1\0"
    encoded += repeated(0x01, 32) + repeated(0x02, 20) + repeated(0x03, 20)
    encoded += b"".join(repeated(i, 32) for i in (0x04, 0x05, 0x06))
    encoded += repeated(0x07, 8) + repeated(0x08, 8) + repeated(0x09, 1)
    encoded += repeated(0x0a, 32) + repeated(0x0b, 8) + repeated(0x0c, 32) + repeated(0x0d, 8)
    encoded += repeated(0x0e, 8) + repeated(0x0f, 8) + repeated(0x10, 32) + repeated(0x1a, 32)
    encoded += b"".join(repeated(i, 32) for i in (0x1b, 0x1c, 0x1d, 0x1e))
    encoded += boundary(0x11) + boundary(0x21)
    encoded += repeated(0x2a, 8) + repeated(0x2b, 32) + repeated(0x2c, 32)
    encoded += repeated(0x2d, 16) + repeated(0x2e, 16)
    if len(encoded) != 906:
        raise ValueError("incorrect encoded size")
    return encoded


def asymmetric() -> bytes:
    def pattern(seed: int, size: int) -> bytes:
        return bytes((seed * 29 + i * 17) & 0xff for i in range(size))

    sizes = (32, 20, 20, 32, 32, 32, 8, 8, 1, 32, 8, 32, 8, 8, 8,
             32, 32, 32, 32, 32, 32, 8, 32, 16, 16, 16, 16, 16, 16, 16,
             8, 32, 16, 16, 16, 16, 16, 16, 16, 8, 32, 32, 16, 16)
    encoded = b"ranvier/v3/transition/v1\0" + b"".join(
        pattern(seed, size) for seed, size in enumerate(sizes)
    )
    if len(encoded) != 906:
        raise ValueError("incorrect encoded size")
    return encoded


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--asymmetric", action="store_true")
    args = parser.parse_args()
    encoded = asymmetric() if args.asymmetric else vector()
    with args.output.open("xb") as output:
        output.write(encoded)
    print(f"bytes={len(encoded)} sha256={hashlib.sha256(encoded).hexdigest()}")


if __name__ == "__main__":
    main()
