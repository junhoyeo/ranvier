#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compose a fresh witness-size CLMM source tree; never rewrite an output path."""
import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STAGING_SHA256 = "442da1dbe4c71c641501afdc34fb295785279e15795eeb8bb0e2a9d01d2fdfae"


def replace_once(text, old, new, label):
    if text.count(old) != 1:
        raise ValueError(f"unexpected {label}")
    return text.replace(old, new)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="new output directory")
    parser.add_argument("publisher", help="key-derived publisher address")
    parser.add_argument("--staging-source", type=Path, required=True)
    args = parser.parse_args()
    # This fixture uses the same independently reviewed key-derived publisher
    # as the minimal AMM oracle, not an arbitrary or reserved address.
    if (not re.fullmatch(r"0x[0-9a-fA-F]{1,64}", args.publisher)
        or int(args.publisher, 16) != int(
            "ad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042", 16)):
        parser.error("publisher must match the key-derived minimal lab account")
    staging = args.staging_source.read_bytes()
    if hashlib.sha256(staging).hexdigest() != STAGING_SHA256:
        parser.error("staging source does not match pinned Aptos")

    files = {}
    def put(name, data):
        if name in files:
            raise ValueError(f"duplicate output: {name}")
        files[name] = data

    def package(source, dest, alias, old_address):
        base = ROOT / source
        for path in sorted(base.rglob("*")):
            rel = path.relative_to(base)
            if any(part in ("build", ".git") for part in rel.parts):
                continue
            if path.is_symlink():
                raise ValueError(f"symlink in input package: {path}")
            if path.is_file():
                data = path.read_bytes()
                if rel.as_posix() == "Move.toml":
                    data = replace_once(data.decode(), f'{alias} = "{old_address}"',
                        f'{alias} = "{args.publisher}"', f"{dest} address").encode()
                put(f"{dest}/{rel.as_posix()}", data)

    package("move-profiles/defi-local", "assets", "defi_local", "0xd3f1")
    package("move-packages/ranvier-clmm", "clmm", "flowx_clmm", "0xc1aa")
    package("move-profiles/clmm-rollback-fixture", "fixture", "rollback_fixture", "0xf17")
    put("assets/sources/read_probe.move", (ROOT / "tools/witness-calibration/read_probe.move").read_bytes())

    manifest = files["clmm/Move.toml"].decode().split("\n[dev-dependencies]", 1)[0] + "\n"
    pool = files["clmm/sources/pool.move"].decode().rstrip()
    if not pool.endswith("}"):
        raise ValueError("unexpected pool source")
    pool = pool[:-1] + "    public fun diagnostic_version(): u64 { 1 }\n}\n"
    # Upgrade controls match the original generator: clone before the minimal
    # entry and its calibration dependency are added to the initial package.
    base_clmm = {key[len("clmm/"):]: value for key, value in files.items() if key.startswith("clmm/")}
    base_clmm["Move.toml"] = manifest.encode()
    base_clmm["sources/pool.move"] = pool.encode()
    for dest, function in (("upgrade", "version"), ("incompatible", "different_version")):
        for rel, data in base_clmm.items():
            if rel == "sources/pool.move":
                data = replace_once(data.decode(), "public fun diagnostic_version(): u64 { 1 }",
                    "public fun diagnostic_version(): u64 { 2 }", "upgrade marker").encode()
            put(f"{dest}/{rel}", data)
        put(f"{dest}/sources/upgrade_probe.move", (
            "// SPDX-License-Identifier: AGPL-3.0-or-later\n"
            "module flowx_clmm::upgrade_probe {\n"
            f"    public fun {function}(): u64 {{ 2 }}\n"
            "}\n").encode())

    entry = """    struct TickDiagnostic has key { sqrt_price: u128 }
    public entry fun record_tick_zero(caller: &signer) {
        defi_local::read_probe::check(@flowx_clmm);
        let sqrt_price = tick_math::get_sqrt_price_at_tick(i32::from(0));
        assert!(sqrt_price == 18446744073709551616, 72);
        move_to(caller, TickDiagnostic { sqrt_price });
    }
"""
    files["clmm/sources/pool.move"] = replace_once(pool, "    public fun diagnostic_version(): u64 { 1 }",
        entry + "    public fun diagnostic_version(): u64 { 1 }", "minimal pool marker").encode()
    files["clmm/Move.toml"] = (manifest + 'RanvierDefiLocal = { local = "../assets" }\n').encode()

    fixture = files["fixture/sources/fixture.move"].decode().rstrip()
    if not fixture.endswith("}"):
        raise ValueError("unexpected fixture source")
    fixture = fixture[:-1] + (
        "    public entry fun assert_pool_version(_caller: &signer, expected: u64) {\n"
        "        assert!(pool::diagnostic_version() == expected, 71);\n"
        "    }\n}\n")
    address = int(args.publisher, 16).to_bytes(32, "big")
    def object_address(seed):
        return hashlib.sha3_256(address + seed + b"\xfe").digest()
    x = object_address(b"tUSDC")
    y_seed = next((f"rollback-output-{i}" for i in range(1024)
                   if x > object_address(f"rollback-output-{i}".encode())), None)
    if y_seed is None:
        raise ValueError("cannot find ordered fixture asset seed")
    files["fixture/sources/fixture.move"] = replace_once(fixture, 'b"rollback-output"',
        f'b"{y_seed}"', "fixture seed").encode()
    fixture_manifest = files["fixture/Move.toml"].decode().replace(
        "../../move-packages/ranvier-clmm", "../clmm").replace("../defi-local", "../assets")
    files["fixture/Move.toml"] = fixture_manifest.encode()
    staging_manifest = (ROOT / "move/Move.toml").read_text().replace(
        'name = "Ranvier"', 'name = "Staging"').replace(
        'ranvier = "0xa11ce"', f'aptos_experimental = "{args.publisher}"')
    put("staging/Move.toml", staging_manifest.encode())
    put("staging/sources/large_packages.move", staging)
    put("source-info.json", (json.dumps({"publisher": args.publisher.lower(),
        "asset_y_seed": y_seed, "staging_sha256": STAGING_SHA256}, indent=2, sort_keys=True) + "\n").encode())

    # Every output is exclusively created once. On failure preserve the partial
    # directory for inspection; never remove or overwrite it.
    args.destination.mkdir()
    for name, data in sorted(files.items()):
        output = args.destination / name
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("xb") as f:
            f.write(data)
    print(f"created {args.destination} ({len(files)} files); not compiled or qualified")


if __name__ == "__main__":
    main()
