#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pin a completed native case before guest execution; not an attestation."""
import argparse
import hashlib
import json
from pathlib import Path


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("setup", type=Path)
    p.add_argument("capture", type=Path)
    p.add_argument("side", choices=("low", "high"))
    p.add_argument("out", type=Path)
    args = p.parse_args()
    if (args.capture / "COMPLETE").read_bytes() != b"fixture-self-consistent diagnostic\n":
        raise ValueError("native capture incomplete")
    paths = {"parent": args.setup / "parent.bcs", "signed": args.setup / "transactions.bcs",
             "features": args.setup / "features.bcs", "gas_v2": args.setup / "gas-v2.bcs",
             "outputs": args.capture / "outputs.bcs", "roots": args.capture / "roots.bcs",
             "witness": args.capture / "witness.bcs", "facts": args.capture / "facts.json"}
    doc = {"side": args.side, "scope": "synthetic local fixture; not an attestation",
           "sha256": {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in paths.items()}}
    with args.out.open("x") as f:
        json.dump(doc, f, indent=2, sort_keys=True)
        f.write("\n")
    print("native_manifest_sha256=" + hashlib.sha256(args.out.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
