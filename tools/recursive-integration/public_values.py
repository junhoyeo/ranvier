#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Decode exact v3 proof public bytes for independent L1 calldata construction."""
import argparse
import hashlib
import json
from pathlib import Path

TRANSITION_DOMAIN = b"ranvier/v3/transition/v1\0"
AGGREGATE_DOMAIN = b"ranvier/v3/aggregate/v1\0"
BOUNDARY_FIELDS = [
    ("depositsCount", 8, True), ("depositsDigest", 32, False),
    ("depositsCumulative", 16, True), ("supply", 16, True),
    ("issuedWithdrawals", 16, True), ("issuedDepositRefunds", 16, True),
    ("feeAccountTransferred", 16, True), ("escrowDeposited", 16, True),
    ("escrowRefunded", 16, True),
]


class Reader:
    def __init__(self, raw, domain, length):
        if len(raw) != length or not raw.startswith(domain):
            raise ValueError("invalid public-value length or domain")
        self.raw = raw
        self.offset = len(domain)

    def take(self, size, integer=False):
        end = self.offset + size
        if end > len(self.raw):
            raise ValueError("truncated public values")
        value = self.raw[self.offset:end]
        self.offset = end
        return int.from_bytes(value, "big") if integer else "0x" + value.hex()

    def fields(self, description):
        return {name: self.take(size, integer) for name, size, integer in description}

    def boundary(self):
        return self.fields(BOUNDARY_FIELDS)

    def finish(self):
        if self.offset != len(self.raw):
            raise ValueError("unconsumed public values")


def decode_transition(raw):
    reader = Reader(raw, TRANSITION_DOMAIN, 906)
    value = reader.fields([
        ("chainId", 32, True), ("vault", 20, False), ("queue", 20, False),
        ("instance", 32, False), ("executionSpecDigest", 32, False),
        ("predecessor", 32, False), ("height", 8, True), ("epoch", 8, True),
        ("mode", 1, True), ("preRoot", 32, False), ("preVersion", 8, True),
        ("postRoot", 32, False), ("postVersion", 8, True),
        ("inputCount", 8, True), ("keptCount", 8, True),
        ("outputsSha3_256", 32, False), ("daCommitment", 32, False),
        ("forcedFrom", 32, True), ("forcedTo", 32, True),
        ("anchorBlock", 32, True), ("forcedAccTo", 32, False),
    ])
    value["oldBoundary"] = reader.boundary()
    value["newBoundary"] = reader.boundary()
    value.update(reader.fields([
        ("outboxCount", 8, True), ("outboxRoot", 32, False),
        ("alphaEffects", 32, False), ("gasUsedTotal", 16, True),
        ("provingCostTotal", 16, True),
    ]))
    reader.finish()
    return value


def decode_aggregate(raw):
    reader = Reader(raw, AGGREGATE_DOMAIN, 1041)
    value = {"childVk": [reader.take(4, True) for _ in range(8)]}
    value.update(reader.fields([
        ("childCount", 8, True), ("chainId", 32, True), ("vault", 20, False),
        ("queue", 20, False), ("instance", 32, False),
        ("executionSpecDigest", 32, False), ("epoch", 8, True), ("mode", 1, True),
        ("predecessor", 32, False), ("firstHeight", 8, True), ("lastHeight", 8, True),
        ("successor", 32, False), ("preRoot", 32, False), ("preVersion", 8, True),
        ("postRoot", 32, False), ("postVersion", 8, True),
        ("inputCount", 8, True), ("keptCount", 8, True),
        ("gasUsedTotal", 16, True), ("provingCostTotal", 16, True),
        ("forcedFrom", 32, True), ("forcedTo", 32, True),
        ("anchorBlock", 32, True), ("forcedAccTo", 32, False),
    ]))
    value["oldBoundary"] = reader.boundary()
    value["newBoundary"] = reader.boundary()
    value.update(reader.fields([
        ("childrenDigest", 32, False), ("outboxesDigest", 32, False),
        ("daDigest", 32, False), ("outputsDigest", 32, False),
        ("alphaEffectsDigest", 32, False), ("forcedCheckpointsDigest", 32, False),
    ]))
    reader.finish()
    return value


def solidity_tuple(value):
    """Render insertion-ordered Solidity structs for cast's tuple parser."""
    return "(" + ",".join(
        solidity_tuple(item) if isinstance(item, dict) else str(item)
        for item in value.values()
    ) + ")"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("public_values", type=Path)
    parser.add_argument("--cast-tuple", action="store_true")
    args = parser.parse_args()
    raw = args.public_values.read_bytes()
    if raw.startswith(TRANSITION_DOMAIN):
        value = decode_transition(raw)
    elif raw.startswith(AGGREGATE_DOMAIN):
        value = decode_aggregate(raw)
    else:
        raise SystemExit("unknown public-value domain")
    if args.cast_tuple:
        if "childVk" in value:
            raise SystemExit("cast tuple output currently accepts child transitions only")
        print(solidity_tuple(value))
    else:
        print(json.dumps({"sha256": hashlib.sha256(raw).hexdigest(), "fields": value}, indent=2))


if __name__ == "__main__":
    main()
