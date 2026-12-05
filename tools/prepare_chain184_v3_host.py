#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare the v3-only genesis host from verified pinned upstream source."""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
HOST = ROOT / "move-profiles/taocoin-chain184-v3/host"
OUT = ROOT / "crates/ranvier-aptos-executor/build/v3-vm-genesis"
FILES = {
    "aptos-move/vm-genesis/src/lib.rs": "d61d67a762c53c38d2ef3685b04a22162551862d7961fefd90d338b035ba2d95",
    "aptos-move/vm-genesis/src/genesis_context.rs": "bbb43b43e2f133bd2a23543e795a54cab1e8e22e0af84438ee231808dee175c3",
    "LICENSE": "a827c2644dc4463e252b890fcf8f1516a18b9a336fa3da3555a9dd8801af6b86",
}
PATCHED = "7bfaa9e7a3fb4b82882c9d14af32dc5e42baab99b1fde22aae6981873faf6568"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    args = parser.parse_args()
    if OUT.exists():
        raise FileExistsError(f"refusing to replace {OUT}; use a fresh checkout")
    with tempfile.TemporaryDirectory(prefix="ranvier-v3-host-") as temporary:
        temp = Path(temporary)
        for name, expected in FILES.items():
            data = subprocess.check_output(["git", "-C", str(args.upstream), "show", f"{PIN}:{name}"])
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError(f"upstream digest mismatch: {name}")
            path = temp / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        subprocess.run(["git", "apply", "--no-index", str(HOST / "no-derivable-authenticators.patch")], cwd=temp, check=True)
        lib = temp / "aptos-move/vm-genesis/src/lib.rs"
        if hashlib.sha256(lib.read_bytes()).hexdigest() != PATCHED:
            raise ValueError("patched genesis host digest mismatch")
        # The tracked shim supplies this crate attribute before including the source.
        source = lib.read_text()
        attribute = "#![forbid(unsafe_code)]\n"
        if source.count(attribute) != 1:
            raise ValueError("unexpected upstream crate attribute")
        lib.write_text(source.replace(attribute, "", 1))
        generated = temp / "v3-vm-genesis"
        generated.mkdir()
        shutil.copytree(lib.parent, generated / "src")
        shutil.copy2(temp / "LICENSE", generated / "LICENSE")
        OUT.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(generated, OUT)
    print(f"prepared v3-only patched genesis host: {OUT}")


if __name__ == "__main__":
    main()
