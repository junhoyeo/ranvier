#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Extract unchanged Aptos hash-native source and license from the pinned Git tree."""
import hashlib
import subprocess
import sys
from pathlib import Path

PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
HERE = Path(__file__).resolve().parent
FILES = {
    "aptos-move/framework/move-stdlib/src/natives/hash.rs": "src/upstream/hash.rs",
    "LICENSE": "LICENSE-APACHE-2.0-APTOS",
}


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 prepare.py /path/to/aptos-core")
    items = []
    for source, destination in FILES.items():
        data = subprocess.check_output(["git", "-C", sys.argv[1], "show", f"{PIN}:{source}"])
        target = HERE / destination
        if target.exists() and target.read_bytes() != data:
            raise SystemExit(f"refusing to replace changed file: {target}")
        items.append((source, target, data))
    for source, target, data in items:
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            target.write_bytes(data)
        print(f"{PIN}:{source} sha256={hashlib.sha256(data).hexdigest()} -> {target}")


if __name__ == "__main__":
    main()
