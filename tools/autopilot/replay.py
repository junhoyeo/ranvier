#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare a public, signed Move swap against native execution and SP1 without proving."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from engine import NATIVE, ROOT
from policy import check
from proof_worker import sha256

CAPTURE = ROOT / "docs/evidence/autopilot-swap"
TARGET = ROOT / "target/autopilot-execution"
EXPECTED = "224b14818d6eaaceb391262cf347e6747449795c644c16d892df0c01dc50afff"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-only", action="store_true")
    parser.add_argument("--binary", type=Path, default=NATIVE)
    args = parser.parse_args()
    expected = CAPTURE / "expected.bin"
    check(sha256(expected) == EXPECTED, "Unexpected public statement")
    native = json.loads(
        subprocess.check_output(
            [args.binary, CAPTURE, CAPTURE], text=True, input='{"op":"replay"}', timeout=120
        )
    )
    check(native.get("executionCompatible"), "Incompatible or rejected native input")
    check(native["executionPublic"] == "0x" + expected.read_bytes().hex(), "Native public statement mismatch")
    print(
        f"Native replay: {native['txHash']} · {native['amount']} → {native['after']['btc'] - native['before']['btc']} base units",
        flush=True,
    )
    if not args.native_only:
        with tempfile.TemporaryDirectory() as temp:
            public = Path(temp) / "guest.bin"
            subprocess.run(
                [
                    TARGET / "autopilot-execution",
                    "--execute-only",
                    TARGET / "ranvier-autopilot-execution",
                    expected,
                    public,
                    CAPTURE / "parent.bcs",
                    CAPTURE / "batch.bcs",
                    CAPTURE / "signed-transaction.bcs",
                ],
                check=True,
                timeout=300,
            )
            check(sha256(public) == EXPECTED, "Guest public statement mismatch")
            print("SP1 replay matched all 282 bytes. Execute-only, not a Groth16 proof.")


if __name__ == "__main__":
    main()
