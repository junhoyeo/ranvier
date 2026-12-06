#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare guest public bytes to independent case, outputs and observation pins."""
import argparse
import hashlib
from pathlib import Path
from make_case import bounded, hash32, u64


def vec(data):
    n = len(data)
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    out.extend(data)
    return bytes(out)


def sha3(data):
    return hashlib.sha3_256(data).digest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--case", type=Path, required=True)
    p.add_argument("--outputs", type=Path, required=True)
    p.add_argument("--observations", type=Path, required=True)
    p.add_argument("--public", type=Path, required=True)
    p.add_argument("--case-sha3", type=hash32, required=True)
    p.add_argument("--outputs-sha3", type=hash32, required=True)
    p.add_argument("--observations-sha3", type=hash32, required=True)
    p.add_argument("--max-output-bytes", type=u64, required=True)
    p.add_argument("--max-observation-bytes", type=u64, required=True)
    p.add_argument("--max-public-bytes", type=u64, required=True)
    a = p.parse_args()
    if not a.max_output_bytes or not a.max_observation_bytes or not a.max_public_bytes:
        raise ValueError("positive operator limits required")
    case = bounded(a.case, 280)
    outputs = bounded(a.outputs, a.max_output_bytes)
    observation = bounded(a.observations, a.max_observation_bytes)
    public = bounded(a.public, a.max_public_bytes)
    if (len(case) != 280 or sha3(case) != a.case_sha3
        or sha3(outputs) != a.outputs_sha3 or case[88:120] != a.outputs_sha3
        or sha3(observation) != a.observations_sha3):
        raise ValueError("independently pinned case/output/observation mismatch")
    # The observation is the already-encoded BCS tuple, not a byte-vector field.
    roots = bytes([2]) + vec(case[120:152]) + vec(case[152:184])
    expected = vec(b"ranvier/lab-witness-size-amm/v1") + vec(case) + vec(outputs) + roots + observation
    if public != expected:
        raise ValueError("complete public values differ from independent oracle")
    print(f"public matches independent pins: bytes={len(public)} sha3={sha3(public).hex()}")
    print("This comparison does not authenticate the parent or verify a proof.")


if __name__ == "__main__":
    main()
