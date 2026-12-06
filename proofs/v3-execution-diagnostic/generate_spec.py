#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Assemble a build-owned unqualified diagnostic spec from captured bytes.

Hashes are explicit provenance checks, not authentication of the source state.
"""
import argparse
import hashlib
import json
from pathlib import Path

DOMAIN = b"ranvier/canonical-execution-spec/v1\0"


def uleb(number):
    result = bytearray()
    while number >= 128:
        result.append((number & 127) | 128)
        number >>= 7
    return bytes(result + bytes([number]))


def value(data):
    return b"\x01" + data


def build_spec(chain_id, verifier, features, gas, exit_policy=None, minimum_user_gas_price=None):
    if not 1 <= chain_id <= 255:
        raise ValueError("chain id must be between 1 and 255")
    if exit_policy is not None and len(exit_policy) != 39:
        raise ValueError("exit policy must be exactly 39 bytes")
    if minimum_user_gas_price is not None and not 1 <= minimum_user_gas_price < 2**64:
        raise ValueError("minimum user gas price must be a nonzero u64")
    gas_policy = (b"\x00\x00" if minimum_user_gas_price is None else
                  value(minimum_user_gas_price.to_bytes(8, "little")) + value(b"\x00"))
    # ExecutionSpecV1 declaration order. VerifierConfigV1 was explicitly
    # designed to serialize identically to the runtime verifier config.
    # All unmeasured fields, policy limits and coefficients remain Placeholder.
    # Disabled delayed fields is a diagnostic assertion to be checked against
    # the same witnessed state and runtime, not inferred by this assembler.
    return b"".join([
        (1).to_bytes(4, "little"), value(b"\x00"), value(bytes([chain_id])), b"\x00",
        b"\x00", b"\x00", b"\x00" * 4,
        value(verifier), value(uleb(len(features)) + features), value(b"\x00"),
        b"\x00" * 4, value(hashlib.sha3_256(gas).digest()), b"\x00", gas_policy,
        b"\x00", b"\x00" * 5,
        (5).to_bytes(4, "little"), b"\x00" * 18,
        b"\x00" * 16, b"\x00" if exit_policy is None else value(exit_policy),
    ])


def read_checked(path, expected):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"input SHA-256 mismatch: {path}")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain-id", type=int, required=True)
    parser.add_argument("--minimum-user-gas-price", type=int, required=True,
                        help="observed parent gas schedule minimum; guest must verify")
    for name in ("verifier", "features", "gas"):
        parser.add_argument(f"--{name}", type=Path, required=True)
        parser.add_argument(f"--{name}-sha256", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    data = [read_checked(getattr(args, n), getattr(args, n + "_sha256"))
            for n in ("verifier", "features", "gas")]
    vector = Path(__file__).resolve().parents[2] / "crates/ranvier-aptos-executor/fixtures/v3-diagnostic-spec/v3-spec-commitment.json"
    policy = bytes.fromhex(json.loads(vector.read_text())["exit_policy_bcs_hex"])
    spec = build_spec(args.chain_id, *data, exit_policy=policy,
                      minimum_user_gas_price=args.minimum_user_gas_price)
    digest = hashlib.sha3_256(DOMAIN + spec).digest()
    args.output_dir.mkdir(mode=0o700)
    for name, content in (("spec.bcs", spec), ("spec-digest.bin", digest)):
        with (args.output_dir / name).open("xb") as output:
            output.write(content)
    print(f"diagnostic_only=true spec_bytes={len(spec)} digest={digest.hex()}")


if __name__ == "__main__":
    main()
