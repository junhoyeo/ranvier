#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate source for a loading experiment, not evidence of execution.

Publication requires a signer whose address equals --publisher. Any signer
may call the entry function. Generated source is not proof of VM loads or gas.
The captured parent must independently pin the same gas schedule used to
choose the count bound below.
"""
import argparse
import re
from pathlib import Path

# The checked-in lab gas-v2 pin allows 768 dependencies. Reserve one slot for
# the entry module; framework dependencies, transaction size, gas, and verifier
# limits can make even smaller generated packages impossible to publish.
LAB_MAX_GENERATED_MODULES = 767


def publisher_address(text: str) -> str:
    if not text.startswith("0x") or not re.fullmatch(r"[0-9A-Fa-f]{1,64}", text[2:]):
        raise argparse.ArgumentTypeError("publisher must be a 32-byte Aptos hex address")
    value = int(text[2:], 16)
    if value < 16:
        raise argparse.ArgumentTypeError("special addresses bypass dependency charging")
    return f"0x{value:064x}"


def count_modules(text: str) -> int:
    try:
        value = int(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError("count must be an integer") from error
    if not 1 <= value <= LAB_MAX_GENERATED_MODULES:
        raise argparse.ArgumentTypeError("count outside the pinned lab dependency ceiling")
    return value


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new output directory")
    parser.add_argument("--publisher", type=publisher_address, required=True)
    parser.add_argument("--count", type=count_modules, required=True)
    parser.add_argument("--shape", choices=("fanout", "chain"), required=True)
    args = parser.parse_args()

    args.directory.mkdir()
    sources = args.directory / "sources"
    sources.mkdir()
    (args.directory / "Move.toml").write_text(
        '# SPDX-License-Identifier: AGPL-3.0-or-later\n'
        '[package]\nname = "ProvingLoadCalls"\nversion = "0.0.0"\n'
        'license = "AGPL-3.0-or-later"\n\n[addresses]\n'
        f'fixture = "{args.publisher}"\n', encoding="utf-8",
    )
    for index in range(args.count):
        previous = (f"fixture::load_{index - 1}::run(x)" if args.shape == "chain" and index else "x")
        (sources / f"load_{index}.move").write_text(
            '// SPDX-License-Identifier: AGPL-3.0-or-later\n'
            f'module fixture::load_{index} {{\n'
            f'    public fun run(x: u64): u64 {{ {previous} + {index + 1} }}\n'
            '}\n', encoding="utf-8",
        )
    if args.shape == "chain":
        body = f"        let result = fixture::load_{args.count - 1}::run(0);\n"
    else:
        body = "        let result = 0;\n" + "".join(
            f"        result = fixture::load_{i}::run(result);\n"
            for i in range(args.count)
        )
    expected = args.count * (args.count + 1) // 2
    (sources / "entry.move").write_text(
        '// SPDX-License-Identifier: AGPL-3.0-or-later\n'
        'module fixture::entry {\n'
        '    public entry fun run(_sender: &signer) {\n'
        + body + f'        assert!(result == {expected}, 1);\n'
        '    }\n}\n', encoding="utf-8",
    )


if __name__ == "__main__":
    main()
