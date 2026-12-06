#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare and compare local generic calibration artifacts; not a trust anchor."""
import argparse
import hashlib
import json
import os
import re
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
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value, flags=re.ASCII):
        raise ValueError("expected a 32-byte hex value")
    result = bytes.fromhex(value)
    if len(result) != 32:
        raise ValueError("expected a 32-byte hex value")
    return result


def number(value, size):
    return int(value).to_bytes(size, "little")


def write_new(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def prepare(a):
    if a.family == "verifier-boundary":
        if not a.verifier_config or a.case not in ("limit", "over", "upgrade-incompatible"):
            raise ValueError("boundary family requires its verifier BCS and a boundary case")
    elif a.verifier_config:
        raise ValueError("verifier BCS is restricted to the boundary family")
    inputs = {name: Path(getattr(a, name)).resolve() for name in
              ("witness", "signed", "outputs", "features", "gas_v2")}
    root_source = "roots" if a.roots else "roots_manifest"
    inputs[root_source] = Path(getattr(a, root_source)).resolve()
    if a.gas_v1:
        inputs["gas_v1"] = Path(a.gas_v1).resolve()
    if a.verifier_config:
        inputs["verifier_config"] = Path(a.verifier_config).resolve()
    if a.family == "260" and not a.capture_recipe:
        raise ValueError("family 260 requires an explicit replay capture recipe")
    if a.family != "260" and (a.capture_recipe or a.replay_receipt or a.observations):
        raise ValueError("AMM replay recipes are restricted to family 260")
    if a.capture_recipe and not a.replay_receipt:
        raise ValueError("capture recipe requires replay-only receipt")
    if a.replay_receipt and not a.capture_recipe:
        raise ValueError("replay receipt requires explicit capture recipe")
    if a.capture_recipe == "amm-replay-observed-v1" and not a.observations:
        raise ValueError("observed recipe requires observation sidecar")
    if a.capture_recipe != "amm-replay-observed-v1" and a.observations:
        raise ValueError("observations only apply to the observed recipe")
    if a.replay_receipt:
        inputs["replay_receipt"] = Path(a.replay_receipt).resolve()
    if a.observations:
        inputs["observations"] = Path(a.observations).resolve()
    if a.native_parent:
        inputs["native_parent"] = Path(a.native_parent).resolve()
    if a.family == "260" and not a.native_parent:
        raise ValueError("family 260 requires the native parent artifact")
    data = {name: path.read_bytes() for name, path in inputs.items()}
    if a.capture_recipe == "amm-replay-observed-v1" and not data["observations"]:
        raise ValueError("observed recipe requires nonempty observation bytes")
    if a.replay_receipt:
        # Empty bytes are a receipt placeholder, not an observation oracle.
        sidecar = data["observations"] if a.observations else b""
        receipt = (vector(b"ranvier/amm-replay-only-bundle/v1")
                   + vector(fixed_hex(a.parent_root)) + number(a.parent_version, 8)
                   + vector(hashlib.sha3_256(data["signed"]).digest())
                   + vector(hashlib.sha3_256(data["witness"]).digest())
                   + vector(hashlib.sha3_256(sidecar).digest()))
        if data["replay_receipt"] != receipt:
            raise ValueError("replay-only receipt mismatch")
    if root_source == "roots_manifest":
        def unique_object(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError(f"duplicate manifest key: {key}")
                result[key] = value
            return result
        source = json.loads(data[root_source], object_pairs_hook=unique_object)
        if (fixed_hex(source["parent_root"]) != fixed_hex(a.parent_root)
                or type(source["parent_version"]) is not int
                or source["parent_version"] != a.parent_version
                or type(source["chain_id"]) is not int or source["chain_id"] != a.chain_id
                or type(source["transaction_count"]) is not int
                or source["transaction_count"] != a.count):
            raise ValueError("source manifest context mismatch")
        roots = source["roots_after"]
        if not isinstance(roots, list) or len(roots) != a.count:
            raise ValueError("source manifest root count mismatch")
        data["roots"] = uleb(len(roots)) + b"".join(fixed_hex(x) for x in roots)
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
    domain = b"ranvier/verifier-boundary/v1" if a.verifier_config else b"ranvier/lab-calibration/v1"
    public = (vector(domain)
              + vector(hashlib.sha3_256(profile).digest())
              + vector(hashlib.sha3_256(data["signed"]).digest())
              + root + version + vector(data["outputs"]) + data["roots"] + post_version)
    if a.verifier_config:
        public += vector(data["verifier_config"])
    out = Path(a.out)
    out.mkdir()
    write_new(out / "profile.bcs", profile)
    write_new(out / "expected-public.bcs", public)
    manifest = {"description": "local fixture metadata; not an authentication anchor",
                "parameters": {k: v for k, v in vars(a).items() if k not in inputs and k != "func"},
                "inputs": {name: {"path": str(path), **digest(data[name])}
                           for name, path in inputs.items()},
                "root_recipe": ("bcs-vector-fixed32-v1" if root_source == "roots"
                                else "manifest-roots-after-fixed32-v1"),
                "converted_roots": digest(data["roots"]),
                "profile": digest(profile), "expected_public": digest(public)}
    write_new(out / "manifest.json", (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
    print(f"prepared {out}; independently pin its manifest and capture provenance")


def compare(a):
    directory = Path(a.prepared)
    manifest_bytes = (directory / "manifest.json").read_bytes()
    if hashlib.sha256(manifest_bytes).digest() != fixed_hex(a.manifest_sha256):
        raise ValueError("manifest does not match independent SHA-256 pin")
    manifest = json.loads(manifest_bytes)
    for name, expected in manifest["inputs"].items():
        actual = digest(Path(expected["path"]).read_bytes())
        if any(actual[k] != expected[k] for k in actual):
            raise ValueError(f"input changed: {name}")
    expected_path = directory / "expected-public.bcs"
    public_path = Path(a.public)
    if os.path.samefile(public_path, expected_path):
        raise ValueError("public output aliases expected-public.bcs")
    profile = (directory / "profile.bcs").read_bytes()
    expected = expected_path.read_bytes()
    actual = public_path.read_bytes()
    if digest(profile) != manifest["profile"] or digest(expected) != manifest["expected_public"]:
        raise ValueError("prepared artifact changed")
    if actual != expected:
        raise ValueError("guest public values differ from native capture")
    print("public bytes match the independently pinned manifest's prepared native capture")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(required=True)
    prep = sub.add_parser("prepare")
    for name in ("witness", "signed", "outputs", "features", "gas-v2", "out",
                 "parent-root", "option-builtin-hash", "mem-builtin-hash", "case"):
        prep.add_argument("--" + name, required=True)
    prep.add_argument("--family", choices=("260", "262", "263", "verifier-boundary"), required=True)
    root_args = prep.add_mutually_exclusive_group(required=True)
    root_args.add_argument("--roots", help="native canonical BCS roots vector")
    root_args.add_argument("--roots-manifest", help="native JSON manifest with ordered roots_after")
    prep.add_argument("--capture-recipe", choices=("amm-replay-empty-v1", "amm-replay-observed-v1"),
                      help="explicit replay-only bundle receipt recipe")
    prep.add_argument("--replay-receipt", help="replay-only bundle receipt")
    prep.add_argument("--observations", help="sidecar for observed recipe only")
    prep.add_argument("--native-parent", help="capture parent artifact for provenance")
    prep.add_argument("--gas-v1", help="omit to pin authenticated absence")
    prep.add_argument("--verifier-config", help="native verifier BCS; selects the separate boundary guest format")
    for name in ("parent-version", "chain-id", "count", "block-gas"):
        prep.add_argument("--" + name, type=int, required=True)
    for name in ("enable-enum-option", "enable-framework-for-option"):
        prep.add_argument("--" + name, type=int, choices=(0, 1), required=True)
    prep.set_defaults(func=prepare)
    comp = sub.add_parser("compare")
    comp.add_argument("--prepared", required=True)
    comp.add_argument("--public", required=True)
    comp.add_argument("--manifest-sha256", required=True, help="independently pinned manifest SHA-256")
    comp.set_defaults(func=compare)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
