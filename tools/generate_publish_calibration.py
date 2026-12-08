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
    parser.add_argument("--padding-bytes", type=int, default=0, help="zero bytes retained in a vector constant")
    parser.add_argument("--linear-ops", type=int, default=0, help="add operations to the last function")
    parser.add_argument("--void-first", action="store_true", help="make the first function a void return")
    parser.add_argument("--signature-pattern", choices=("shared", "distinct"), help="use nine shared or varying parameter types")
    args = parser.parse_args()
    if not args.address.startswith("0x") or not 1 <= len(args.address[2:]) <= 64:
        parser.error("address must be a 0x-prefixed hex account address")
    if any(c not in "0123456789abcdefABCDEF" for c in args.address[2:]):
        parser.error("invalid hexadecimal address")
    if args.functions < 1:
        parser.error("function count must be positive")
    if not 0 <= args.padding_bytes <= 65535 or args.linear_ops < 0:
        parser.error("padding must be 0..65535 bytes and operations nonnegative")
    if args.signature_pattern and (args.functions > 512 or args.padding_bytes or args.linear_ops or args.void_first):
        parser.error("signature fixtures allow at most 512 functions and no other shaping options")
    if args.void_first and args.padding_bytes:
        parser.error("void-first cannot be combined with padding-bytes")
    if args.functions == 1 and args.void_first and args.linear_ops:
        parser.error("functions=1 with void-first and linear-ops is rejected; drop void-first")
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
        if args.padding_bytes:
            source.write(f'    const PADDING: vector<u8> = x"{"00" * args.padding_bytes}";\n')
        for i in range(args.functions):
            if args.signature_pattern:
                value = i if args.signature_pattern == "distinct" else 0
                params = ", ".join(f"_p{j}: {'u64' if value & (1 << j) else 'u8'}" for j in range(9))
                source.write(f"    public fun f{i}({params}) {{}}\n")
            elif i == args.functions - 1 and args.linear_ops:
                has_padding = i == 0 and args.padding_bytes > 0
                result = "(u64, vector<u8>)" if has_padding else "u64"
                source.write(f"    public fun f{i}(x: u64): {result} {{\n")
                source.write("        let y = x;\n")
                for _ in range(args.linear_ops):
                    source.write("        y = y ^ 1;\n")
                source.write("        (y, PADDING)\n    }\n" if has_padding else "        y\n    }\n")
            elif i == 0 and args.void_first:
                source.write("    public fun f0() {}\n")
            elif i == 0 and args.padding_bytes:
                source.write("    public fun f0(): vector<u8> { PADDING }\n")
            else:
                source.write(f"    public fun f{i}(x: u64): u64 {{ x }}\n")
        source.write("}\n")
    print(f"generated {args.functions} functions at {args.address}; compiled size and validity not measured")


if __name__ == "__main__":
    main()
