#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare the offline address CLI and committed vectors with the local Move view."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from derive_address import derive

HERE = Path(__file__).resolve().parent


def check(aptos: Path, scratch: Path) -> None:
    home = scratch / "home"
    home.mkdir()
    session = scratch / "session"

    def run(*args: str):
        out = subprocess.run(
            [aptos, *args], cwd=scratch,
            env={"HOME": str(home), "TMPDIR": str(scratch), "PATH": os.defpath, "APTOS_DISABLE_TELEMETRY": "true"},
            stdout=subprocess.PIPE, text=True, check=True,
        )
        return json.loads(out.stdout)["Result"]

    # No network/fork, funded accounts, signed transactions or module publication.
    run("move", "sim", "init", "--path", str(session))
    for profile, module, filename in [
        ("prototype", "0xcafe", "golden.json"),
        ("chain184", "0x1", "golden-chain184.json"),
    ]:
        golden = json.loads((HERE / filename).read_bytes())
        wallet = golden["message"]["wallet"]
        derived = derive(profile, wallet)
        if (derived["abstractPublicKey"] != golden["abstractPublicKey"]
                or derived["account"] != golden["message"]["account"]):
            raise ValueError(f"{profile}: Python derivation differs from {filename}")
        # A Move address may be displayed without its leading zeroes.
        [address] = run(
            "move", "view", "--session", str(session),
            "--function-id", "0x1::account_abstraction::derive_account_address_view",
            "--args", f"address:{module}", "string:eip712_account", "string:authenticate",
            "hex:" + derived["abstractPublicKey"][2:],
        )
        if not re.fullmatch(r"0x[0-9a-fA-F]{1,64}", address):
            raise ValueError(f"{profile}: invalid address from Move view")
        if int(address, 16).to_bytes(32, "big") != bytes.fromhex(derived["account"][2:]):
            raise ValueError(f"{profile}: Move view differs from {filename}")
        print(f"{profile}: Python, Move view and {filename} agree on {derived['account']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aptos", type=Path, required=True, help="path to the pinned Aptos CLI (7.11.1)")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        check(args.aptos.resolve(strict=True), Path(directory))
