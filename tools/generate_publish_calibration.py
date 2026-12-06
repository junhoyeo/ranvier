#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate deterministic local Move source; no compiler, signatures or bounds are implied."""
import argparse
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path, help="new package directory")
    parser.add_argument("--address", required=True, help="local publisher address, e.g. 0x123")
    parser.add_argument("--functions", type=int, required=True, help="positive function count")
    args = parser.parse_args()
    if not args.address.startswith("0x") or not 1 <= len(args.address[2:]) <= 64:
        parser.error("address must be a 0x-prefixed hex account address")
    if any(c not in "0123456789abcdefABCDEF" for c in args.address[2:]):
        parser.error("invalid hexadecimal address")
    if args.functions < 1:
        parser.error("function count must be positive")
    args.output.mkdir()  # Do not overwrite an existing fixture.
    (args.output / "sources").mkdir()
    (args.output / "Move.toml").write_text(
        "# SPDX-License-Identifier: AGPL-3.0-or-later\n"
        "[package]\nname = \"PublishCalibration\"\nversion = \"0.1.0\"\n"
        "license = \"AGPL-3.0-or-later\"\n\n[addresses]\n"
        f'publish_calibration = "{args.address}"\n'
    )
    with (args.output / "sources" / "fixture.move").open("x") as source:
        source.write("// SPDX-License-Identifier: AGPL-3.0-or-later\n")
        source.write("module publish_calibration::fixture {\n")
        for i in range(args.functions):
            source.write(f"    public fun f{i}(x: u64): u64 {{ x }}\n")
        source.write("}\n")
    print(f"generated {args.functions} functions at {args.address}; compiled size and validity not measured")


if __name__ == "__main__":
    main()
