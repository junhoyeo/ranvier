#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate the relocated CLMM source trees for the local AMM lab fixtures.

Profiles:
  amm24    the 24-transaction corpus (`amm_guest_fixture`)
  minimal  the same trees, with a state-writing caller entry added to the
           initial pool module (`minimal_amm_fixture`)

The output directory must not exist. Nothing is compiled here; the trees are
compiled by `compile_sources.py`.
"""
import argparse
import hashlib
import json
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STAGING_SHA256 = "442da1dbe4c71c641501afdc34fb295785279e15795eeb8bb0e2a9d01d2fdfae"
POOL_MARKER = "    public fun diagnostic_version(): u64 { 1 }"
MINIMAL_ENTRY = """    struct TickDiagnostic has key { sqrt_price: u128 }
    public entry fun record_tick_zero(caller: &signer) {
        let sqrt_price = tick_math::get_sqrt_price_at_tick(i32::from(0));
        assert!(sqrt_price == 18446744073709551616, 72);
        move_to(caller, TickDiagnostic { sqrt_price });
    }
"""


def replace_once(text, old, new, label):
    if text.count(old) != 1:
        raise ValueError(f"unexpected {label}")
    return text.replace(old, new)


def append_to_module(path, addition, label):
    text = path.read_text()
    if not text.rstrip().endswith("}"):
        raise ValueError(f"unexpected {label} source")
    path.write_text(text.rstrip()[:-1] + addition + "}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("profile", choices=("amm24", "minimal"))
    parser.add_argument("destination", type=Path, help="new output directory")
    parser.add_argument("publisher", help="hex address printed by `<exporter> addresses`")
    parser.add_argument("--staging-source", type=Path, required=True,
                        help="pinned aptos-experimental large_packages.move")
    args = parser.parse_args()
    staging_bytes = args.staging_source.read_bytes()
    staging_sha256 = hashlib.sha256(staging_bytes).hexdigest()
    if staging_sha256 != STAGING_SHA256:
        parser.error(f"staging source does not match the pinned Aptos revision: {staging_sha256}")
    if not re.fullmatch(r"0x[0-9a-fA-F]{1,64}", args.publisher):
        parser.error("publisher must be a hex Aptos address")
    if int(args.publisher, 16) <= 0xF or int(args.publisher, 16) == 0xA11CE:
        parser.error("publisher must not be reserved (0x0..0xf or 0xa11ce)")
    args.destination.mkdir()

    def copy_package(source, name, address_name, old_address):
        destination = args.destination / name
        shutil.copytree(ROOT / source, destination, ignore=shutil.ignore_patterns("build", ".git"))
        manifest = destination / "Move.toml"
        manifest.write_text(replace_once(manifest.read_text(), f'{address_name} = "{old_address}"',
                                         f'{address_name} = "{args.publisher}"', f"{name} manifest"))
        return destination

    assets = copy_package("move-profiles/defi-local", "assets", "defi_local", "0xd3f1")
    clmm = copy_package("move-packages/ranvier-clmm", "clmm", "flowx_clmm", "0xc1aa")
    fixture = copy_package("move-profiles/clmm-rollback-fixture", "fixture", "rollback_fixture", "0xf17")
    clmm_manifest = clmm / "Move.toml"
    clmm_manifest.write_text(clmm_manifest.read_text().split("\n[dev-dependencies]", 1)[0] + "\n")
    # The marker is part of the actual pool module. Signed calls before and after
    # the compatible upgrade distinguish the old and new executable code.
    append_to_module(clmm / "sources/pool.move", POOL_MARKER + "\n", "pool")
    append_to_module(fixture / "sources/fixture.move",
        "    public entry fun assert_pool_version(_caller: &signer, expected: u64) {\n"
        "        assert!(pool::diagnostic_version() == expected, 71);\n"
        "    }\n", "fixture")
    fixture_manifest = fixture / "Move.toml"
    fixture_text = replace_once(fixture_manifest.read_text(), "../../move-packages/ranvier-clmm",
                                "../clmm", "fixture CLMM path")
    fixture_manifest.write_text(replace_once(fixture_text, "../defi-local", "../assets",
                                             "fixture assets path"))
    # Pool requires the lexicographic address of X to exceed Y. Relocating the
    # publisher changes both named-object addresses, so select a deterministic
    # local Y seed satisfying that comparator instead of relying on fixed addresses.
    address = int(args.publisher, 16).to_bytes(32, "big")

    def object_address(seed):
        return hashlib.sha3_256(address + seed + b"\xfe").digest()

    x_address = object_address(b"tUSDC")
    for i in range(1024):
        y_seed = f"rollback-output-{i}"
        if x_address > object_address(y_seed.encode()):
            break
    else:
        raise RuntimeError("could not find ordered fixture asset seed")
    fixture_source = fixture / "sources/fixture.move"
    fixture_source.write_text(replace_once(fixture_source.read_text(), 'b"rollback-output"',
                                           f'b"{y_seed}"', "fixture output object seed"))
    for name, function in (("upgrade", "version"), ("incompatible", "different_version")):
        destination = args.destination / name
        shutil.copytree(clmm, destination)
        pool = destination / "sources/pool.move"
        pool.write_text(replace_once(pool.read_text(), POOL_MARKER,
                                     POOL_MARKER.replace("{ 1 }", "{ 2 }"), "pool marker"))
        (destination / "sources/upgrade_probe.move").write_text(
            "// SPDX-License-Identifier: AGPL-3.0-or-later\n"
            "module flowx_clmm::upgrade_probe {\n"
            f"    public fun {function}(): u64 {{ 2 }}\n"
            "}\n"
        )
    if args.profile == "minimal":
        pool = clmm / "sources/pool.move"
        pool.write_text(replace_once(pool.read_text(), POOL_MARKER, MINIMAL_ENTRY + POOL_MARKER,
                                     "generated pool marker"))
    staging = args.destination / "staging"
    (staging / "sources").mkdir(parents=True)
    manifest = (ROOT / "move/Move.toml").read_text()
    manifest = replace_once(manifest, 'name = "Ranvier"', 'name = "Staging"', "staging name")
    manifest = replace_once(manifest, 'ranvier = "0xa11ce"', f'aptos_experimental = "{args.publisher}"',
                            "staging address")
    (staging / "Move.toml").write_text(manifest)
    (staging / "sources/large_packages.move").write_bytes(staging_bytes)
    (args.destination / "source-info.json").write_text(json.dumps({
        "publisher": args.publisher.lower(), "asset_y_seed": y_seed, "staging_sha256": staging_sha256,
    }, indent=2, sort_keys=True) + "\n")
    print(f"profile={args.profile} publisher={args.publisher} asset_y_seed={y_seed} "
          f"staging_sha256={staging_sha256} packages={args.destination}")


if __name__ == "__main__":
    main()
