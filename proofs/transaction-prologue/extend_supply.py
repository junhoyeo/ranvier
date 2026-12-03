#!/usr/bin/env python3
"""Pack already-exported public openings for the version-9 b-alt diagnostic. No state access."""
from pathlib import Path
import subprocess
import sys
import tempfile

if len(sys.argv) != 3:
    sys.exit("usage: python3 extend_supply.py /path/to/extend_witnesses NEW_READS.bcs")
exe = str(Path(sys.argv[1]).resolve())
out = Path(sys.argv[2]).resolve()
here = Path(__file__).resolve().parent
core = here.parent / "move-core-session/fixture"
pay = core / "payment-supply"
f = here / "fixture"
with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    v1_key = tmp / "v1.key"
    v1_key.write_bytes(bytes.fromhex("0619dc29a0aac8fa146714058e8dd6d2d0f3bdf5f6331907bf91f3acd81e6935"))
    rows = [
        ("resource", "0x1", "0x1::coin::CoinConversionMap", f / "coin-conversion-map.bcs"),
        ("table", "0x19e024f0a7ab09c9de6c524bec711ea46431b068d7fa6f119affb617d2406029", f / "aptos-coin-type-info-key.bcs", f / "aptos-coin-metadata-row.bcs"),
        ("resource", "0x1", "0x1::coin::CoinInfo<0x1::aptos_coin::AptosCoin>", pay / "coin-info.bcs"),
        ("table", "0x1b854694ae746cdbd8d44186ca4929b2b337df21d1c74633be19b2710552fdca", v1_key, pay / "v1-supply.bcs"),
        ("resource", "0xa", "0x1::object::ObjectGroup", core / "group-loader/apt-metadata-group.bcs"),
        ("resource", "0x2188a8053e4387100513e8ee81e8c927f269df9264c6d8563855638616c8dfa6", "0x1::object::ObjectGroup", pay / "recipient-group.bcs"),
    ]
    prior = core / "payment-loader/after-a-state-reads.bcs"
    for index, row in enumerate(rows):
        destination = out if index == len(rows)-1 else tmp / f"reads-{index}.bcs"
        subprocess.run([exe, prior, *row, destination], check=True)
        prior = destination
