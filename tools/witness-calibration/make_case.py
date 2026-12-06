#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build one public case from independently supplied pins; not an oracle."""
import argparse
import hashlib
import json
from pathlib import Path


def hash32(value):
    try:
        raw = bytes.fromhex(value.removeprefix("0x"))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected 32-byte hexadecimal pin") from exc
    if len(raw) != 32:
        raise argparse.ArgumentTypeError("expected 32-byte hexadecimal pin")
    return raw


def u64(value):
    try:
        n = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected unsigned 64-bit integer") from exc
    if not 0 <= n < 2**64:
        raise argparse.ArgumentTypeError("outside unsigned 64-bit range")
    return n


def bounded(path, maximum):
    with path.open("rb") as f:
        data = f.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError(f"{path} exceeds operator-supplied limit")
    return data


def sha3(data):
    return hashlib.sha3_256(data).digest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--export", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True, help="new case file")
    p.add_argument("--root", type=hash32, required=True)
    p.add_argument("--version", type=u64, required=True)
    p.add_argument("--signed-sha3", type=hash32, required=True)
    p.add_argument("--outputs-sha3", type=hash32, required=True)
    p.add_argument("--root-after-publish", type=hash32, required=True)
    p.add_argument("--root-after-call", type=hash32, required=True)
    p.add_argument("--publisher", type=hash32, required=True)
    p.add_argument("--caller", type=hash32, required=True)
    p.add_argument("--pool-sha3", type=hash32, required=True)
    p.add_argument("--blob-bytes", type=u64, required=True)
    p.add_argument("--max-signed-bytes", type=u64, required=True)
    p.add_argument("--max-output-bytes", type=u64, required=True)
    p.add_argument("--max-manifest-bytes", type=u64, required=True)
    a = p.parse_args()
    if not a.blob_bytes or not a.max_signed_bytes or not a.max_output_bytes or not a.max_manifest_bytes:
        raise ValueError("positive operator limits and blob size are required")
    signed = bounded(a.export / "transactions.bcs", a.max_signed_bytes)
    outputs = bounded(a.export / "outputs.bcs", a.max_output_bytes)
    manifest = json.loads(bounded(a.export / "manifest.json", a.max_manifest_bytes))
    if sha3(signed) != a.signed_sha3 or sha3(outputs) != a.outputs_sha3:
        raise ValueError("export bytes do not match independent pins")
    if (manifest.get("scope") != "witness-size-calibration-no-delayed-fields-lab"
        or manifest.get("parent_root") != a.root.hex()
        or manifest.get("parent_version") != a.version
        or hash32(manifest.get("publisher", "")) != a.publisher
        or hash32(manifest.get("caller", "")) != a.caller
        or manifest.get("roots_after") != [a.root_after_publish.hex(), a.root_after_call.hex()]
        or manifest.get("blob", {}).get("requested_bytes") != a.blob_bytes):
        raise ValueError("manifest differs from independent case pins")
    # BCS Case consists only of fixed arrays and little-endian u64 fields.
    case = (a.root + a.version.to_bytes(8, "little") + a.signed_sha3
        + len(signed).to_bytes(8, "little") + a.blob_bytes.to_bytes(8, "little")
        + a.outputs_sha3 + a.root_after_publish + a.root_after_call
        + a.publisher + a.caller + a.pool_sha3)
    if len(case) != 8 * 32 + 3 * 8:
        raise ValueError("unexpected case length")
    with a.out.open("xb") as f:
        f.write(case)
    print(f"case_sha3={sha3(case).hex()} bytes={len(case)}")


if __name__ == "__main__":
    main()
