#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Extract the pinned hash native and the existing isolated prod-config partition."""
import hashlib
import subprocess
import sys
from pathlib import Path

PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
HERE = Path(__file__).resolve().parent


def read(repo, name):
    return subprocess.check_output(["git", "-C", repo, "show", f"{PIN}:{name}"])


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: prepare.py /path/to/aptos-core")
    repo = sys.argv[1]
    hash_path = "aptos-move/framework/move-stdlib/src/natives/hash.rs"
    config_path = "aptos-move/aptos-vm-environment/src/prod_configs.rs"
    config = read(repo, config_path).decode()
    config = config[:config.index("/// A collection of on-chain randomness API configs")]
    config = (config[:config.index("use aptos_types::{")]
              + "use aptos_types::on_chain_config::{FeatureFlag, Features, TimedFeatureFlag, TimedFeatureOverride, TimedFeatures};\n"
              + config[config.index("use move_binary_format"):])
    files = [
        (hash_path, "src/upstream/hash.rs", read(repo, hash_path)),
        (config_path + " (partition)", "src/upstream/prod_configs.rs", config.encode()),
        ("LICENSE", "LICENSE-APACHE-2.0-APTOS", read(repo, "LICENSE")),
    ]
    for source, name, data in files:
        out = HERE / name
        if out.exists() and out.read_bytes() != data:
            raise SystemExit(f"refusing to replace changed file: {out}")
    for source, name, data in files:
        out = HERE / name
        out.parent.mkdir(parents=True, exist_ok=True)
        if not out.exists():
            out.write_bytes(data)
        print(f"{PIN}:{source} sha256={hashlib.sha256(data).hexdigest()} -> {out}")


if __name__ == "__main__":
    main()
