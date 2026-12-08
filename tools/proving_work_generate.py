#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate a synthetic Move package with a large literal and a module chain."""

import argparse
from pathlib import Path


def nonnegative(value: str) -> int:
    result = int(value)
    if result < 0:
        raise argparse.ArgumentTypeError("must be nonnegative")
    return result


def positive(value: str) -> int:
    result = nonnegative(value)
    if result == 0:
        raise argparse.ArgumentTypeError("must be positive")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new output directory (must not exist)")
    parser.add_argument("--depth", type=positive, required=True, help="number of chain modules")
    parser.add_argument(
        "--payload-bytes", type=nonnegative, required=True,
        help="number of ASCII bytes in the large module byte-string literal",
    )
    args = parser.parse_args()

    args.directory.mkdir()
    sources = args.directory / "sources"
    sources.mkdir()
    with (args.directory / "Move.toml").open("x", encoding="utf-8", newline="\n") as output:
        output.write(
            '# SPDX-License-Identifier: AGPL-3.0-or-later\n'
            '[package]\nname = "ProvingWorkFixture"\nversion = "0.0.0"\n'
            'license = "AGPL-3.0-or-later"\n\n[addresses]\nfixture = "0xa11ce"\n'
        )
    with (sources / "large.move").open("x", encoding="utf-8", newline="\n") as output:
        output.write('// SPDX-License-Identifier: AGPL-3.0-or-later\n'
                     'module fixture::large {\n    public fun payload(): vector<u8> { b"')
        remaining = args.payload_bytes
        chunk = "a" * 65536
        while remaining:
            count = min(remaining, len(chunk))
            output.write(chunk[:count])
            remaining -= count
        output.write('" }\n}\n')

    for index in range(args.depth):
        body = "x" if index == 0 else f"fixture::chain_{index - 1}::run(x)"
        with (sources / f"chain_{index}.move").open("x", encoding="utf-8", newline="\n") as output:
            output.write(
                '// SPDX-License-Identifier: AGPL-3.0-or-later\n'
                f'module fixture::chain_{index} {{\n'
                f'    public fun run(x: u64): u64 {{ {body} }}\n'
                '}\n'
            )


if __name__ == "__main__":
    main()
