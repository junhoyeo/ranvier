#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Split the local guest output frame into new output and root files."""
import argparse
from pathlib import Path


def unframe(data: bytes) -> tuple[bytes, bytes]:
    if len(data) < 40:
        raise ValueError("truncated frame")
    size = int.from_bytes(data[:8], "big")
    if size != len(data) - 40:
        raise ValueError("invalid frame length")
    return data[8:8 + size], data[8 + size:]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("frame", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    output, root = unframe(args.frame.read_bytes())
    with args.output.open("xb") as file:
        file.write(output)
    with args.root.open("xb") as file:
        file.write(root)


if __name__ == "__main__":
    main()
