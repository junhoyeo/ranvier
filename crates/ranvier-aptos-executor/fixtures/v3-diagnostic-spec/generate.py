#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build the non-finalizable chain-4 verifier diagnostic spec fixture."""
import hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXPECTED = {
    "verifier.bcs": "cc3e026acaaea9a961ddfbd875a597857f659ab91f9fb94c610eef358f25a311",
    "features.bcs": "9f320b621f2d193e27508b56fce86ad7b325a218889e43765b3adcc7c0777933",
    "gas-v2.bcs": "d2e247ca8d365f7f46ebe859fa7750b1e69978789dbf904c9a24b635d5153c31",
    "witness.bcs": "4c7d9f097864e2c1c79cd342ce8040e4735a9e3b777ea3f0fa23581eec110b49",
}

def read(name):
    value = (HERE / name).read_bytes()
    if hashlib.sha256(value).hexdigest() != EXPECTED[name]:
        raise ValueError(f"fixture hash mismatch: {name}")
    return value

def uleb(n):
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    return bytes(out + bytes([n]))

def value(data):
    return b"\x01" + data

def u64(n):
    return n.to_bytes(8, "little")

def main():
    verifier, features, gas = (read(name) for name in ("verifier.bcs", "features.bcs", "gas-v2.bcs"))
    read("witness.bcs")
    # Independent BCS assembly in ExecutionSpecV1 declaration order.
    # Unmeasured and unauthenticated profile fields stay Placeholder.
    spec = b"".join([
        (1).to_bytes(4, "little"), value(b"\x00"), value(b"\x04"), b"\x00",
        b"\x00", b"\x00", b"\x00" * 4,
        value(verifier), value(uleb(len(features)) + features), value(b"\x00"),
        b"\x00" * 4, value(hashlib.sha3_256(gas).digest()), b"\x00" * 3,
        b"\x00", b"\x00" * 5,
        (6).to_bytes(4, "little"), b"\x00" * 19,
        b"\x00" * 16, b"\x00",  # DA fields and uncalibrated exit policy
    ])
    digest = hashlib.sha3_256(b"ranvier/canonical-execution-spec/v1\0" + spec).digest()
    (HERE / "spec.bcs").write_bytes(spec)
    (HERE / "spec-digest.bin").write_bytes(digest)
    print(f"spec bytes={len(spec)} sha3={digest.hex()}")

if __name__ == "__main__":
    main()
