#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compile every binary of tools/v3-integration-native from a clean checkout.

genesis.rs includes the generated genesis host under
crates/ranvier-aptos-executor/build/v3-integration-vm-genesis, and the crate
patches aptos-vm to .v3-guest/aptos-vm. Both are gitignored. This gate creates
whichever of them is missing with the existing digest-checked preparers,
verifies any that already exist, and then runs
``cargo check --locked --offline --bins`` on the crate. It never replaces an
existing generated input.
"""

import argparse
import filecmp
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "tools/v3-integration-native/Cargo.toml"
GENERAL = ROOT / "proofs/general-move-v3"
CHAIN184_PREPARER = ROOT / "proofs/chain184-settlement-draft/prepare_overlays.py"


def load_materializer():
    spec = importlib.util.spec_from_file_location(
        "materialize_v3_integration", ROOT / "tools/materialize_v3_integration.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def tree_digest(root: Path) -> str:
    # Same definition as proofs/general-move-v3/prepare_overlays.py.
    digest = hashlib.sha256()
    for entry in sorted(root.rglob("*")):
        if entry.is_file() and entry.name != ".DS_Store":
            digest.update(str(entry.relative_to(root)).encode())
            digest.update(hashlib.sha256(entry.read_bytes()).hexdigest().encode())
    return digest.hexdigest()


def same_tree(left: Path, right: Path) -> bool:
    def files(root):
        return sorted(p.relative_to(root) for p in root.rglob("*") if p.is_file())

    names = files(left)
    if names != files(right):
        return False
    return all(filecmp.cmp(left / name, right / name, shallow=False) for name in names)


def ensure_genesis_host(upstream: Path) -> None:
    materializer = load_materializer()
    host = materializer.DEFAULT_HOST_OUT
    if not host.exists():
        materializer.prepare_host(upstream, host)
        return
    with tempfile.TemporaryDirectory(prefix="ranvier-host-check-") as temporary:
        fresh = Path(temporary) / "host"
        materializer.prepare_host(upstream, fresh)
        if not same_tree(host, fresh):
            raise SystemExit(f"existing genesis host differs from the pinned recipe: {host}")
    print(f"existing genesis host verified: {host}")


def ensure_v3_aptos_vm(upstream: Path, registry: Path, ranvier_repo: Path) -> None:
    vm = ROOT / ".v3-guest/aptos-vm"
    wanted = json.loads((GENERAL / "overlay-digests.json").read_text())["v3-aptos-vm"]
    if vm.exists():
        if not vm.is_dir() or tree_digest(vm) != wanted:
            raise SystemExit(f"existing v3 aptos-vm differs from the pinned overlay: {vm}")
        print(f"existing v3 aptos-vm verified: {vm}")
        return
    if not (ROOT / ".chain184-guest").exists():
        # Called directly so the adapter revision can come from a git repo
        # other than this tree (an exported tree has no history).
        subprocess.run(
            [sys.executable, str(CHAIN184_PREPARER), str(upstream), str(registry), str(ranvier_repo)],
            check=True,
        )
    subprocess.run(
        [sys.executable, str(GENERAL / "prepare_overlays.py"), str(upstream), str(registry)],
        check=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True,
                        help="aptos-core checkout at e33e3c1b9e8c4780b488df66fed58ee990de8b16")
    parser.add_argument("--registry-cache", type=Path, required=True,
                        help="Cargo registry cache directory holding rand-0.7.3, rand_core-0.5.1, "
                             "ring-0.16.20 and jsonwebtoken-8.3.0 .crate archives")
    parser.add_argument("--ranvier-repo", type=Path, default=ROOT,
                        help="git repository containing Ranvier commit 334fcf49 (default: this tree)")
    args = parser.parse_args()
    sys.stdout.reconfigure(line_buffering=True)
    upstream = args.upstream.resolve()
    ensure_genesis_host(upstream)
    ensure_v3_aptos_vm(upstream, args.registry_cache.resolve(), args.ranvier_repo.resolve())
    subprocess.run(
        ["cargo", "check", "--locked", "--offline", "--manifest-path", str(MANIFEST), "--bins"],
        check=True,
    )
    print("v3-integration-native binaries compile")


if __name__ == "__main__":
    main()
