#!/usr/bin/env python3
"""Exercise the compiled native-liquidity market in an isolated, temporary VM."""

import json
import math
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
BINARY = Path(
    os.environ.get(
        "RANVIER_LIQUIDITY_BINARY",
        ROOT / "crates/ranvier-aptos-executor/target/debug/examples/liquidity",
    )
)
PACKAGES = Path(
    os.environ.get(
        "RANVIER_LIQUIDITY_PACKAGES",
        ROOT / "target/native-liquidity-packages",
    )
)
A = "0x" + "11" * 20
B = "0x" + "22" * 20
MAX = (1 << 64) - 1


class Market(unittest.TestCase):
    def invoke(self, op, wallet=None, *, fails=False, **fields):
        req = dict(op=op, **fields)
        if wallet:
            req["evmOwner"] = wallet
        if op not in ("genesis", "state"):
            req.setdefault("timestamp", 1_800_000_000)
        proc = subprocess.run(
            [BINARY, self.directory, PACKAGES],
            input=json.dumps(req),
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        result = json.loads(proc.stdout)
        if fails:
            self.assertIn("error", result)
        else:
            self.assertNotIn("error", result)
        return result

    def test_signed_market(self):
        with tempfile.TemporaryDirectory() as self.directory:
            ledger = Path(self.directory) / "ledger.bcs"
            public = self.invoke("genesis")
            self.assertEqual((public["feeRate"], public["tickSpacing"]), (3000, 60))
            self.assertEqual(int(public["sqrtPriceX64"]), math.isqrt((1 << 128) // 450))
            self.assertNotIn("owner", public)
            self.assertEqual(public["ranges"][0]["liquidity"], public["liquidity"])
            original = ledger.read_bytes()
            first = self.invoke("state", A)
            second = self.invoke("state", B)
            self.assertNotEqual(first["owner"], second["owner"])
            self.assertEqual(first["head"], public["head"])
            self.assertEqual(second["version"], public["version"])
            self.assertEqual(original, ledger.read_bytes())
            self.assertEqual(
                (first["balanceX"], first["balanceY"]), (100_000_000_000, 200_000_000)
            )
            args = dict(
                lower=-61140, upper=-59940, liquidity=2_000_000_000, maxX=MAX, maxY=MAX
            )
            self.invoke("add", A, **(args | {"maxX": 0}), fails=True)
            self.invoke("add", A, **(args | {"lower": -61141}), fails=True)
            self.assertEqual(original, ledger.read_bytes())
            added = self.invoke("add", A, **args)
            self.assertEqual(added["owner"], first["owner"])
            self.assertEqual(
                added["liquidity"], public["liquidity"] + args["liquidity"]
            )
            position = added["positions"][0]
            pid = position["positionId"]
            self.assertEqual(pid, public["nextPositionId"])
            self.assertEqual(
                added["reserveX"] - public["reserveX"],
                first["balanceX"] - added["balanceX"],
            )
            self.assertEqual(
                added["reserveY"] - public["reserveY"],
                first["balanceY"] - added["balanceY"],
            )
            self.assertRegex(added["txHash"], r"^0x[0-9a-f]{64}$")
            increased = self.invoke(
                "add", A, positionId=pid, liquidity=1_000_000_000, maxX=MAX, maxY=MAX
            )
            self.assertEqual(
                increased["positions"][0]["position"], position["position"]
            )
            self.assertEqual(increased["positions"][0]["liquidity"], 3_000_000_000)
            checkpoint = ledger.read_bytes()
            self.invoke(
                "remove", B, positionId=pid, liquidity=1, minX=0, minY=0, fails=True
            )
            self.invoke("collect", B, positionId=pid, fails=True)
            self.invoke(
                "remove", A, positionId=pid, liquidity=1, minX=MAX, minY=MAX, fails=True
            )
            self.invoke("swap", B, amount=10_000_000_000, minY=MAX, fails=True)
            self.invoke("collect", A, positionId=pid, fails=True)
            self.assertEqual(checkpoint, ledger.read_bytes())
            # Cross the user's lower tick. Only the maker earns fees beyond it.
            swap = self.invoke("swap", B, amount=10_000_000_000, minY=1)
            self.assertLess(swap["currentTick"], args["lower"])
            self.assertEqual(swap["liquidity"], public["liquidity"])
            self.assertEqual(swap["positions"], [])
            self.assertGreaterEqual(swap["feeX"], 30_000_000)
            accrued = self.invoke("state", A)
            fees = accrued["positions"][0]["feesX"]
            self.assertGreater(fees, 0)
            self.assertLess(fees, swap["feeX"])
            self.assertEqual(accrued["positions"][0]["owedX"], fees)
            self.assertEqual(accrued["positions"][0]["principalY"], 0)
            self.assertEqual(accrued["balanceX"], increased["balanceX"])
            self.invoke("swap", B, amount=1_000_000_000, minY=1)
            self.assertEqual(self.invoke("state", A)["positions"][0]["feesX"], fees)
            removed = self.invoke(
                "remove", A, positionId=pid, liquidity=3_000_000_000, minX=0, minY=0
            )
            debt = removed["positions"][0]
            self.assertEqual(debt["liquidity"], 0)
            self.assertEqual(debt["feesX"], fees)
            self.assertEqual(
                debt["owedX"], accrued["positions"][0]["principalX"] + fees
            )
            self.assertEqual(removed["balanceX"], increased["balanceX"])
            collected = self.invoke("collect", A, positionId=pid)
            self.assertEqual(collected["balanceX"], removed["balanceX"] + debt["owedX"])
            self.assertEqual(collected["positions"][0]["owedX"], 0)
            self.assertEqual(collected["positions"][0]["feesX"], 0)
            self.assertEqual(self.invoke("state")["head"], collected["head"])
            self.assertEqual(self.invoke("state", B)["positions"], [])
            self.assertEqual(self.invoke("genesis")["head"], collected["head"])


if __name__ == "__main__":
    unittest.main()
