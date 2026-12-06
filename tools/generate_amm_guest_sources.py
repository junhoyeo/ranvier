#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate local CLMM packages relocated to a key-derived publisher."""
import argparse
import hashlib
import json
import re
import shutil
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("destination", type=Path, help="new empty destination")
parser.add_argument("publisher", help="hex address emitted by amm_guest_fixture addresses")
parser.add_argument("--staging-source", type=Path, required=True, help="pinned Aptos large_packages.move")
args = parser.parse_args()
staging_bytes = args.staging_source.read_bytes()
staging_sha256 = hashlib.sha256(staging_bytes).hexdigest()
if staging_sha256 != "442da1dbe4c71c641501afdc34fb295785279e15795eeb8bb0e2a9d01d2fdfae":
    parser.error(f"staging source does not match Aptos e33e3c1: {staging_sha256}")
if not re.fullmatch(r"0x[0-9a-fA-F]{1,64}", args.publisher):
    parser.error("publisher must be a hex Aptos address")
if int(args.publisher, 16) <= 10:
    parser.error("publisher must be outside the reserved range")
root = Path(__file__).resolve().parents[1]
args.destination.mkdir()

def copy_package(source, name, address_name, old_address):
    destination = args.destination / name
    shutil.copytree(root / source, destination, ignore=shutil.ignore_patterns("build", ".git"))
    path = destination / "Move.toml"
    data = path.read_text()
    old = f'{address_name} = "{old_address}"'
    if data.count(old) != 1:
        raise ValueError(f"unexpected manifest: {path}")
    data = data.replace(old, f'{address_name} = "{args.publisher}"')
    path.write_text(data)
    return destination

assets = copy_package("move-profiles/defi-local", "assets", "defi_local", "0xd3f1")
clmm = copy_package("move-packages/ranvier-clmm", "clmm", "flowx_clmm", "0xc1aa")
fixture = copy_package("move-profiles/clmm-rollback-fixture", "fixture", "rollback_fixture", "0xf17")
p = clmm / "Move.toml"
p.write_text(p.read_text().split("\n[dev-dependencies]", 1)[0] + "\n")
# The diagnostic marker is part of the actual pool module. Signed calls before
# and after the compatible upgrade distinguish the old and new executable code.
pool = clmm / "sources/pool.move"
pool_source = pool.read_text()
if not pool_source.rstrip().endswith("}"):
    raise ValueError("unexpected pool source")
pool.write_text(pool_source.rstrip()[:-1] + "    public fun diagnostic_version(): u64 { 1 }\n}\n")
fixture_source = fixture / "sources/fixture.move"
fixture_text = fixture_source.read_text()
if not fixture_text.rstrip().endswith("}"):
    raise ValueError("unexpected fixture source")
fixture_source.write_text(fixture_text.rstrip()[:-1] +
    "    public entry fun assert_pool_version(_caller: &signer, expected: u64) {\n"
    "        assert!(pool::diagnostic_version() == expected, 71);\n"
    "    }\n}\n")
p = fixture / "Move.toml"
data = p.read_text().replace('../../move-packages/ranvier-clmm', '../clmm').replace('../defi-local', '../assets')
p.write_text(data)
# Pool requires the lexicographic address of X to exceed Y. Relocating the
# publisher changes both named-object addresses, so select a deterministic local
# Y seed satisfying that comparator rather than relying on fixed addresses.
address = int(args.publisher, 16).to_bytes(32, "big")
def object_address(seed):
    return hashlib.sha3_256(address + seed + b"\xfe").digest()
x_address = object_address(b"tUSDC")
for i in range(1024):
    y_seed = f"rollback-output-{i}".encode()
    if x_address > object_address(y_seed):
        break
else:
    raise RuntimeError("could not find ordered fixture asset seed")
p = fixture / "sources/fixture.move"
data = p.read_text()
old_seed = 'b"rollback-output"'
if data.count(old_seed) != 1:
    raise ValueError("unexpected fixture output object seed")
p.write_text(data.replace(old_seed, f'b"{y_seed.decode()}"'))
for name, function in (("upgrade", "version"), ("incompatible", "different_version")):
    dest = args.destination / name
    shutil.copytree(clmm, dest)
    versioned_pool = dest / "sources/pool.move"
    pool_text = versioned_pool.read_text()
    original = "public fun diagnostic_version(): u64 { 1 }"
    if pool_text.count(original) != 1:
        raise ValueError("unexpected pool marker")
    versioned_pool.write_text(pool_text.replace(original, "public fun diagnostic_version(): u64 { 2 }"))
    (dest / "sources/upgrade_probe.move").write_text(
        "// SPDX-License-Identifier: AGPL-3.0-or-later\n"
        "module flowx_clmm::upgrade_probe {\n"
        f"    public fun {function}(): u64 {{ 2 }}\n"
        "}\n"
    )
staging = args.destination / "staging"
(staging / "sources").mkdir(parents=True)
manifest = (root / "move/Move.toml").read_text()
manifest = manifest.replace('name = "Ranvier"', 'name = "Staging"')
manifest = manifest.replace('ranvier = "0xa11ce"', f'aptos_experimental = "{args.publisher}"')
(staging / "Move.toml").write_text(manifest)
(staging / "sources/large_packages.move").write_bytes(staging_bytes)
(args.destination / "source-info.json").write_text(json.dumps({
    "publisher": args.publisher.lower(), "asset_y_seed": y_seed.decode(),
    "staging_sha256": staging_sha256,
}, indent=2, sort_keys=True) + "\n")
print(f"publisher={args.publisher} asset_y_seed={y_seed.decode()} staging_sha256={staging_sha256} packages={args.destination}")
