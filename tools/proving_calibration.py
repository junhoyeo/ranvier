#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare and compare local generic calibration artifacts; not a trust anchor."""
import argparse
import hashlib
import json
from pathlib import Path


def uleb(n):
    if n < 0:
        raise ValueError("negative length")
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    return bytes(out + bytes([n]))


def vector(data):
    return uleb(len(data)) + data


def count_prefix(data):
    n = 0
    for i, b in enumerate(data[:5]):
        if i == 4 and b > 15:
            break
        n |= (b & 127) << (7 * i)
        if b < 128:
            if uleb(n) != data[:i + 1]:
                break
            return n, i + 1
    raise ValueError("invalid BCS vector length")


def digest(data):
    return {"sha256": hashlib.sha256(data).hexdigest(),
            "sha3_256": hashlib.sha3_256(data).hexdigest()}


def fixed_hex(value):
    value = value.removeprefix("0x")
    if len(value) != 64:
        raise ValueError("expected a 32-byte hex value")
    return bytes.fromhex(value)


def number(value, size):
    return int(value).to_bytes(size, "little")


def write_new(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def prepare(a):
    inputs = {name: Path(getattr(a, name)).resolve() for name in
              ("witness", "signed", "outputs", "roots", "features", "gas_v2")}
    if a.gas_v1:
        inputs["gas_v1"] = Path(a.gas_v1).resolve()
    data = {name: path.read_bytes() for name, path in inputs.items()}
    signed_count, _ = count_prefix(data["signed"])
    output_count, _ = count_prefix(data["outputs"])
    root_count, offset = count_prefix(data["roots"])
    if not a.count or (signed_count, output_count, root_count) != (a.count,) * 3:
        raise ValueError("signed/output/root counts differ from requested count")
    # HashValue is serialized as a fixed 32-byte value in the native roots vector.
    if len(data["roots"]) - offset != 32 * a.count:
        raise ValueError("unexpected roots encoding")
    root = fixed_hex(a.parent_root)
    version = number(a.parent_version, 8)
    post_version = number(a.parent_version + a.count, 8)
    gas_v1 = b"\x00" if "gas_v1" not in data else b"\x01" + vector(data["gas_v1"])
    if not a.family or not a.case:
        raise ValueError("family and case must be nonempty")
    profile = (b"\x01" + vector(a.family.encode()) + vector(a.case.encode())
               + hashlib.sha3_256(data["witness"]).digest()
               + hashlib.sha3_256(data["signed"]).digest()
               + root + version + number(a.chain_id, 1) + number(a.count, 8)
               + vector(data["features"]) + gas_v1 + vector(data["gas_v2"])
               + number(a.block_gas, 8) + bytes([a.enable_enum_option, a.enable_framework_for_option])
               + fixed_hex(a.option_builtin_hash) + fixed_hex(a.mem_builtin_hash)
               + vector(data["outputs"]) + data["roots"])
    public = (vector(b"ranvier/lab-calibration/v1")
              + vector(hashlib.sha3_256(profile).digest())
              + vector(hashlib.sha3_256(data["signed"]).digest())
              + root + version + vector(data["outputs"]) + data["roots"] + post_version)
    out = Path(a.out)
    out.mkdir()
    write_new(out / "profile.bcs", profile)
    write_new(out / "expected-public.bcs", public)
    manifest = {"description": "local fixture metadata; not an authentication anchor",
                "parameters": {k: v for k, v in vars(a).items() if k not in inputs and k != "func"},
                "inputs": {name: {"path": str(inputs[name]), **digest(contents)}
                           for name, contents in data.items()},
                "profile": digest(profile), "expected_public": digest(public)}
    write_new(out / "manifest.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
    print(f"prepared {out}; independently pin its manifest and capture provenance")


def compare(a):
    directory = Path(a.prepared)
    manifest = json.loads((directory / "manifest.json").read_text())
    for name, expected in manifest["inputs"].items():
        actual = digest(Path(expected["path"]).read_bytes())
        if any(actual[k] != expected[k] for k in actual):
            raise ValueError(f"input changed: {name}")
    for filename, key in (("profile.bcs", "profile"), ("expected-public.bcs", "expected_public")):
        if digest((directory / filename).read_bytes()) != manifest[key]:
            raise ValueError(f"artifact changed: {filename}")
    expected = (directory / "expected-public.bcs").read_bytes()
    if Path(a.public).read_bytes() != expected:
        raise ValueError("guest public values differ from native capture")
    print("public bytes match prepared native capture; manifest still needs independent authentication")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(required=True)
    prep = sub.add_parser("prepare")
    for name in ("witness", "signed", "outputs", "roots", "features", "gas-v2", "out",
                 "parent-root", "option-builtin-hash", "mem-builtin-hash", "family", "case"):
        prep.add_argument("--" + name, required=True)
    prep.add_argument("--gas-v1", help="omit to pin authenticated absence")
    for name in ("parent-version", "chain-id", "count", "block-gas"):
        prep.add_argument("--" + name, type=int, required=True)
    for name in ("enable-enum-option", "enable-framework-for-option"):
        prep.add_argument("--" + name, type=int, choices=(0, 1), required=True)
    prep.set_defaults(func=prepare)
    comp = sub.add_parser("compare")
    comp.add_argument("--prepared", required=True)
    comp.add_argument("--public", required=True)
    comp.set_defaults(func=compare)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
