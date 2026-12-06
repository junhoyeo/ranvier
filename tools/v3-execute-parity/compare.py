#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare locally captured execute-only artifacts; does not authenticate lineage."""
import argparse
import hashlib
import json
from pathlib import Path


def sha3(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def compare(genesis: Path, expected_genesis_sha3: str, native_output: Path,
            guest_output: Path, native_root: Path, guest_root: Path) -> dict:
    genesis_bytes = genesis.read_bytes()
    if sha3(genesis_bytes) != expected_genesis_sha3:
        raise ValueError("genesis bytes do not match expected SHA3-256")
    native = native_output.read_bytes()
    guest = guest_output.read_bytes()
    if native != guest:
        raise ValueError("native and guest output bytes differ")
    native_post = native_root.read_bytes()
    guest_post = guest_root.read_bytes()
    if len(native_post) != 32 or len(guest_post) != 32:
        raise ValueError("post-state roots must be 32 raw bytes")
    if native_post != guest_post:
        raise ValueError("native and guest post-state roots differ")
    return {"diagnostic_only": True, "genesis_sha3_256": sha3(genesis_bytes),
            "output_sha3_256": sha3(native), "output_bytes": len(native),
            "post_root_hex": native_post.hex()}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("genesis", type=Path)
    parser.add_argument("expected_genesis_sha3")
    parser.add_argument("native_output", type=Path)
    parser.add_argument("guest_output", type=Path)
    parser.add_argument("native_post_root", type=Path)
    parser.add_argument("guest_post_root", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.genesis, args.expected_genesis_sha3,
                             args.native_output, args.guest_output,
                             args.native_post_root, args.guest_post_root), sort_keys=True))


if __name__ == "__main__":
    main()
