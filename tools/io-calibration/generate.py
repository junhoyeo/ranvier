#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate the local Move package for the deterministic fixture publisher."""
import argparse
import re
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("publisher", help="publisher address printed by io_fixture_publisher")
    args = parser.parse_args()
    if not re.fullmatch(r"0x[0-9a-fA-F]{1,64}", args.publisher) or int(args.publisher, 16) < 16:
        parser.error("publisher must be a non-special Aptos address")
    args.directory.mkdir()
    (args.directory / "sources").mkdir()
    (args.directory / "sources" / "io_probe.move").write_text(
        (Path(__file__).parent / "probe.move").read_text())
    (args.directory / "Move.toml").write_text(
        '# SPDX-License-Identifier: AGPL-3.0-or-later\n'
        '[package]\nname = "IOCalibration"\nversion = "0.0.0"\n'
        'license = "AGPL-3.0-or-later"\n\n[addresses]\n'
        f'calibration = "{args.publisher}"\n\n[dependencies]\n'
        'AptosFramework = { git = "https://github.com/aptos-labs/aptos-core.git", '
        'subdir = "aptos-move/framework/aptos-framework", '
        'rev = "e33e3c1b9e8c4780b488df66fed58ee990de8b16" }\n')


if __name__ == "__main__":
    main()
