#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build DA-v1 Keccak preimages independently of the Solidity encoder.

The digest constants were independently generated using OpenSSL KECCAK-256;
this script can verify the resulting binary digest files without Python Keccak
or nonstandard packages. These are codec vectors, not an executable v3 batch.
"""
import argparse
from pathlib import Path

DOMAIN = b"ranvier/da-envelope/v1\0"
VECTORS = {
    "empty": (b"", "3aa9a1b8dc01e3ab5dd863f620ff806d1a33cc766f1f595e34cd051db976c29a"),
    "abc": (b"abc", "5d46414725cc7dd2d022f733fe903395cf1ffead8e9911e1aacf395e67c8e92b"),
    "binary": (bytes.fromhex("000102ff00"), "5c974c4cf5e38696dcce67c27b1fe77b3a39dd48d2282a749750e3d371032ef5"),
    "long": (bytes(range(256)), "97354dcf84122945141f4e4c7f0d322cb032c1dbb0453dce6457f6af1114ce33"),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("write", "verify"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.action == "write":
        args.directory.mkdir(parents=True, exist_ok=False)
    for name, (envelope, expected) in VECTORS.items():
        preimage = DOMAIN + len(envelope).to_bytes(8, "big") + envelope
        if args.action == "write":
            (args.directory / f"{name}.preimage").write_bytes(preimage)
        else:
            if (args.directory / f"{name}.preimage").read_bytes() != preimage:
                raise ValueError(f"{name}: preimage mismatch")
            if (args.directory / f"{name}.digest").read_bytes().hex() != expected:
                raise ValueError(f"{name}: OpenSSL Keccak mismatch")
    print(f"{args.action}: {len(VECTORS)} vectors")


if __name__ == "__main__":
    main()
