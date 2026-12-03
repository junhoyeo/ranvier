#!/usr/bin/env python3
"""Extract the pinned native interface, signer, and on-chain feature logic for the isolated guest."""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"


def git(*args):
    return subprocess.check_output(["git", "-C", sys.argv[1], *args])


def emit(src, dst, omit_config_helpers=False):
    data = git("show", f"{PIN}:{src}")
    if omit_config_helpers:
        # Only these host config-registry / test-genesis items need the full node type graph.
        for token in (b"use crate::on_chain_config::OnChainConfig;", b"impl OnChainConfig for Features {", b"pub fn aptos_test_feature_flags_genesis() -> ChangeSet {", b"use move_core_types::{"):
            if data.count(token) != 1:
                raise ValueError(f"unexpected number of matches for {token!r}")
            data = data.replace(token, b"#[cfg(any())]\n" + token)
    out = HERE / dst
    if out.exists():
        if out.read_bytes() != data:
            sys.exit(f"refusing to replace changed file: {out}")
    else:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)


if len(sys.argv) != 2:
    sys.exit("usage: python3 prepare.py /path/to/aptos-core")
subprocess.run(["bash", str(HERE.parent / "authenticated-signer-gas/prepare.sh"), sys.argv[1]], check=True)
base = "aptos-move/aptos-native-interface/src"
for name in git("ls-tree", "-r", "--name-only", f"{PIN}:{base}").decode().splitlines():
    emit(f"{base}/{name}", f"port/native-interface/src/{name}")
for name in ("chain_id.rs", "on_chain_config/timed_features.rs", "on_chain_config/aptos_features.rs"):
    emit(f"types/src/{name}", f"port/native-config/src/upstream/{Path(name).name}", name.endswith("aptos_features.rs"))
emit("aptos-move/framework/move-stdlib/src/natives/signer.rs", "src/upstream/signer.rs")
