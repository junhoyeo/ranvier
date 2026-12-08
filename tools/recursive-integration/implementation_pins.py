#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fingerprint exact source trees embedded in the local generic profile."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def tree(paths):
    records = {}
    for relative in paths:
        path = ROOT / relative
        files = [path] if path.is_file() else sorted(path.rglob("*"))
        for file in files:
            if not file.is_file() or file.suffix not in (".rs", ".toml", ".lock", ".patch", ".s"):
                continue
            name = file.relative_to(ROOT).as_posix()
            records[name] = hashlib.sha3_256(file.read_bytes()).hexdigest()
    if not records:
        raise ValueError("empty implementation inventory")
    digest = hashlib.sha3_256(b"ranvier/v3-implementation-tree/v1\0")
    for name, value in sorted(records.items()):
        encoded = name.encode()
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
        digest.update(bytes.fromhex(value))
    return digest.hexdigest(), records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    groups = {
        "vm": [".v3-guest/aptos-vm", ".v3-guest/aptos-block-executor", "patches/move-vm-runtime", "patches/aptos-vm-environment-boundary"],
        "verifier": ["patches/move-bytecode-verifier"],
        "deserializer": ["patches/bcs", "crates/ranvier-aptos-executor/src/fast_witness.rs", "proofs/general-move-v3/Cargo.lock"],
        "native": [".chain184-guest/aptos-crypto", ".chain184-guest/aptos-types", "patches/ed25519-dalek", "patches/keccak", "patches/tiny-keccak"],
    }
    pins, inventories = {}, {}
    for name, paths in groups.items():
        pins[name], inventories[name] = tree(paths)
    with args.output.open("x") as stream:
        json.dump(pins, stream, indent=2)
        stream.write("\n")
    with args.output.with_suffix(".inventory.json").open("x") as stream:
        json.dump(inventories, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
