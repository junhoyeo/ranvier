#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check the local I/O pair and both guest host outputs against prepared public bytes.

Requires independently pinned manifest digests and operator-supplied run receipts.
The receipts are not attestations and cannot prove which executable was run.
"""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path


def read_case(setup, capture, prepared, public_path, gas_log, clock_log, manifest_pin, receipt_path, native_manifest, native_pin, side):
    if (capture / "COMPLETE").read_bytes() != b"fixture-self-consistent diagnostic\n":
        raise ValueError("capture is incomplete")
    facts = json.loads((capture / "facts.json").read_text())
    signed = (setup / "transactions.bcs").read_bytes()
    parent = (setup / "parent.bcs").read_bytes()
    witness = (capture / "witness.bcs").read_bytes()
    if (facts["signed_vector_bytes"] != len(signed) or not signed.startswith(b"\x01")
        or facts["signed_transaction_bytes"] != len(signed) - 1
        or facts["witness_bytes"] != len(witness)):
        raise ValueError("capture size mismatch")
    sha = lambda data: hashlib.sha256(data).hexdigest()
    native_bytes = native_manifest.read_bytes()
    if sha(native_bytes) != native_pin.lower():
        raise ValueError("native manifest differs from independent pre-guest pin")
    native = json.loads(native_bytes)
    if native["side"] != side:
        raise ValueError("wrong native manifest case")
    native_paths = {"parent": setup / "parent.bcs", "signed": setup / "transactions.bcs",
                    "features": setup / "features.bcs", "gas_v2": setup / "gas-v2.bcs",
                    "outputs": capture / "outputs.bcs", "roots": capture / "roots.bcs",
                    "witness": capture / "witness.bcs", "facts": capture / "facts.json"}
    if set(native["sha256"]) != set(native_paths):
        raise ValueError("unexpected native manifest inputs")
    for name, path in native_paths.items():
        if sha(path.read_bytes()) != native["sha256"][name]:
            raise ValueError(f"native artifact changed: {name}")
    manifest_bytes = (prepared / "manifest.json").read_bytes()
    if sha(manifest_bytes) != manifest_pin.lower():
        raise ValueError("prepared manifest differs from independent pin")
    manifest = json.loads(manifest_bytes)
    params = manifest["parameters"]
    if (params["family"] != "io" or params["case"] != side
        or params["parent_root"].removeprefix("0x").lower() != facts["parent_root"].removeprefix("0x").lower()
        or params["parent_version"] != facts["parent_version"]
        or params["chain_id"] != facts["chain_id"] or params["count"] != 1):
        raise ValueError("prepared case/context differs from native facts")
    sources = {"witness": capture / "witness.bcs", "signed": setup / "transactions.bcs",
               "outputs": capture / "outputs.bcs", "roots": capture / "roots.bcs",
               "features": setup / "features.bcs", "gas_v2": setup / "gas-v2.bcs",
               "native_parent": setup / "parent.bcs"}
    if set(manifest["inputs"]) != set(sources):
        raise ValueError("unexpected prepared inputs")
    hashes = {}
    for name, path in sources.items():
        data = path.read_bytes()
        record = manifest["inputs"][name]
        if sha(data) != record["sha256"] or hashlib.sha3_256(data).hexdigest() != record["sha3_256"]:
            raise ValueError(f"prepared input mismatch: {name}")
        hashes[name] = sha(data)
    profile = (prepared / "profile.bcs").read_bytes()
    expected_path = prepared / "expected-public.bcs"
    expected = expected_path.read_bytes()
    if os.path.samefile(public_path, expected_path):
        raise ValueError("public output aliases expected output")
    if sha(profile) != manifest["profile"]["sha256"] or sha(expected) != manifest["expected_public"]["sha256"]:
        raise ValueError("prepared artifacts changed")
    hashes.update({"manifest": sha(manifest_bytes), "profile": sha(profile),
                   "expected_public": sha(expected), "facts": sha((capture / "facts.json").read_bytes()),
                   "public": sha(public_path.read_bytes()), "gas_log": sha(gas_log.read_bytes()),
                   "clock_log": sha(clock_log.read_bytes())})
    receipt = json.loads(receipt_path.read_text())
    for name, expected_hash in {
        "profile_sha256": hashes["profile"], "witness_sha256": hashes["witness"],
        "signed_sha256": hashes["signed"], "public_sha256": hashes["public"],
        "gas_log_sha256": hashes["gas_log"], "clock_log_sha256": hashes["clock_log"],
    }.items():
        if receipt.get(name) != expected_hash:
            raise ValueError(f"host receipt mismatch: {name}")
    if (receipt.get("gas_exit") != 0 or receipt.get("clock_exit") != 0
        or not receipt.get("gas_command") or not receipt.get("clock_command")):
        raise ValueError("missing successful host command/exit records")
    for name in ("elf_sha256", "gas_host_sha256", "execute_host_sha256"):
        if not re.fullmatch(r"[0-9a-f]{64}", receipt.get(name, "")):
            raise ValueError(f"invalid host receipt hash: {name}")
    hashes["receipt"] = sha(receipt_path.read_bytes())
    hashes["native_manifest"] = sha(native_bytes)
    facts["artifact_sha256"] = hashes
    if public_path.read_bytes() != expected:
        raise ValueError("execute-host public values differ")
    gas_lines = re.findall(r"^pgu=(\d+) instructions=(\d+) exit=(\d+) public_hex=([0-9a-f]*)$",
                           gas_log.read_text(), flags=re.MULTILINE)
    if len(gas_lines) != 1 or gas_lines[0][2] != "0" or bytes.fromhex(gas_lines[0][3]) != expected:
        raise ValueError("proving-gas host output differs or failed")
    clocks = re.findall(r"SP1 execution: exit=(\d+), global_clk=(\d+), elapsed_ms=(\d+), public_bytes=(\d+)",
                        clock_log.read_text())
    if len(clocks) != 1 or clocks[0][0] != "0" or int(clocks[0][3]) != len(expected):
        raise ValueError("execute-host report differs or failed")
    facts["pgu"] = int(gas_lines[0][0])
    facts["instructions"] = int(gas_lines[0][1])
    facts["global_clk"] = int(clocks[0][1])
    context = {k: params[k] for k in ("parent_root", "parent_version", "chain_id", "count", "block_gas",
               "enable_enum_option", "enable_framework_for_option", "option_builtin_hash", "mem_builtin_hash")}
    return facts, parent, signed, receipt, context


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("setup", "capture", "prepared", "public", "gas-log", "clock-log", "receipt"):
        for case in ("low", "high"):
            parser.add_argument(f"--{case}-{name}", type=Path, required=True)
    for side in ("low", "high"):
        parser.add_argument(f"--{side}-native-manifest", type=Path, required=True)
        parser.add_argument(f"--{side}-native-pin", required=True)
    parser.add_argument("--low-manifest-pin", required=True)
    parser.add_argument("--high-manifest-pin", required=True)
    parser.add_argument("--out", type=Path, required=True, help="new pair completion JSON")
    a = parser.parse_args()
    if os.path.samefile(a.low_clock_log, a.high_clock_log):
        raise ValueError("clock logs must be distinct files")
    if os.path.samefile(a.low_gas_log, a.high_gas_log):
        raise ValueError("proving-gas logs must be distinct files")
    rows = []
    for side in ("low", "high"):
        rows.append(read_case(*(getattr(a, f"{side}_{name}") for name in
            ("setup", "capture", "prepared", "public", "gas_log", "clock_log", "manifest_pin", "receipt", "native_manifest", "native_pin")), side))
    low, high = rows
    if low[1] != high[1] or low[0]["parent_root"] != high[0]["parent_root"]:
        raise ValueError("parents differ")
    if low[4] != high[4] or low[0]["parent_version"] != 2:
        raise ValueError("execution contexts differ or unexpected parent version")
    for name in ("features", "gas_v2", "native_parent"):
        if low[0]["artifact_sha256"][name] != high[0]["artifact_sha256"][name]:
            raise ValueError(f"different execution pin: {name}")
    for name in ("elf_sha256", "gas_host_sha256", "execute_host_sha256"):
        if low[3][name] != high[3][name]:
            raise ValueError(f"different host or ELF: {name}")
    for name in ("profile", "signed", "witness", "manifest"):
        if low[0]["artifact_sha256"][name] == high[0]["artifact_sha256"][name]:
            raise ValueError(f"low and high reused {name}")
    if (low[0]["skeleton"] != high[0]["skeleton"]
        or low[0]["signed_transaction_bytes"] != high[0]["signed_transaction_bytes"]):
        raise ValueError("transaction skeleton or encoded transaction length differs")
    if len(low[2]) != len(high[2]) or low[2] == high[2]:
        raise ValueError("signed transaction lengths differ or transactions are identical")
    if (low[0]["count"] * 10 != high[0]["count"]
        or low[0]["population"] != high[0]["population"]
        or high[0]["population"] != high[0]["count"]):
        raise ValueError("not an N/10N pair from one population")
    from residual import calculate
    result = calculate(low[0], high[0])
    report = {"completion": "io-calibration-pair-v1", "low": low[0], "high": high[0],
              "residual": result,
              "scope": "synthetic fixture; shared root is not an authenticated chain anchor"}
    with a.out.open("x") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
