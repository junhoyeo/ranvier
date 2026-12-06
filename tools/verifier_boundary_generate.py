#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate boundary/upgrade Move sources. Source alone is not execution evidence."""
import argparse
import re
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new output directory")
    parser.add_argument("--publisher", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"0x[0-9a-fA-F]{1,64}", args.publisher) or int(args.publisher, 16) < 16:
        parser.error("publisher must be a non-special address")
    args.directory.mkdir()
    # The two boundary cases differ only by one public empty function. Upgrade
    # variants have the same definition count but a removed public function.
    for name, count, rename in (("limit", 2048, False), ("over", 2049, False),
                                ("upgrade-base", 2048, False), ("upgrade-incompatible", 2048, True)):
        case = args.directory / name
        (case / "sources").mkdir(parents=True)
        (case / "Move.toml").write_text(
            '# SPDX-License-Identifier: AGPL-3.0-or-later\n'
            '[package]\nname = "VerifierBoundary"\nversion = "0.0.0"\n'
            'license = "AGPL-3.0-or-later"\n\n[addresses]\n'
            f'fixture = "{args.publisher}"\n', encoding="utf-8")
        names = [f"f{i:04d}" for i in range(count)]
        if rename:
            names[-1] = "removed_replacement"
        body = "".join(f"    public fun {function}() {{}}\n" for function in names)
        (case / "sources" / "boundary.move").write_text(
            '// SPDX-License-Identifier: AGPL-3.0-or-later\n'
            'module fixture::boundary {\n' + body + '}\n', encoding="utf-8")


if __name__ == "__main__":
    main()
