#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Record operator-supplied host/run artifacts; this is not an attestation."""
import argparse
import hashlib
import json
from pathlib import Path


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("elf", "gas-host", "execute-host", "profile", "witness", "signed",
                 "public", "gas-log", "clock-log"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--gas-command", required=True)
    p.add_argument("--clock-command", required=True)
    p.add_argument("--gas-exit", type=int, required=True)
    p.add_argument("--clock-exit", type=int, required=True)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    receipt = {"gas_command": args.gas_command, "clock_command": args.clock_command,
               "gas_exit": args.gas_exit, "clock_exit": args.clock_exit}
    for key, path in vars(args).items():
        if isinstance(path, Path) and key != "out":
            receipt[key + "_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    with args.out.open("x") as stream:
        json.dump(receipt, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
