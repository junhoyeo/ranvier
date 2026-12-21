#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Signed, isolated liquidity checks; also run the compiled VM when present."""

import json
import os
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from eth_account import Account
from eth_account.messages import encode_typed_data

from engine import Invalid
from liquidity_service import LiquidityService

ROOT = Path(__file__).resolve().parents[2]
BINARY = Path(
    os.environ.get(
        "RANVIER_LIQUIDITY_BINARY",
        ROOT / "crates/ranvier-aptos-executor/target/debug/examples/liquidity",
    )
)
PACKAGES = Path(
    os.environ.get(
        "RANVIER_LIQUIDITY_PACKAGES", ROOT / "target/native-liquidity-packages"
    )
)
ADD = dict(op="add", lower=-66900, upper=-65700, liquidity="2000000000")
SWAP = dict(op="swap", amount="10000000000")
ORIGIN = "https://app.test"


def sign(account, prepared):
    typed = prepared["typedData"]
    signature = Account.sign_message(
        encode_typed_data(full_message=typed), account.key
    ).signature
    return dict(typedData=typed, signature="0x" + signature.hex())


def word(n):
    return "0x" + f"{n:064x}"


class Fixture(LiquidityService):
    """Small ledger fixture for authorization and persistence without a Rust build."""

    def _run(self, directory, request):
        path = Path(directory) / "ledger.bcs"
        if request["op"] == "genesis":
            path.write_text(
                json.dumps(
                    dict(
                        initialized=True,
                        pool=word(1),
                        assetX=word(2),
                        assetY=word(3),
                        symbolX="tUSDC",
                        symbolY="tBTC",
                        decimalsX=6,
                        decimalsY=8,
                        feeRate=3000,
                        tickSpacing=60,
                        sqrtPriceX64="652190891266639110",
                        currentTick=-66850,
                        liquidity=60_000_000_000,
                        reserveX=492104803684,
                        reserveY=622723774,
                        ranges=[
                            dict(lower=-73800, upper=-60000, liquidity=60_000_000_000)
                        ],
                        nextPositionId=2,
                        version=9,
                        head=word(9),
                        txHash=None,
                    )
                )
            )
            return json.loads(path.read_text())
        pool = json.loads(path.read_text())
        owner = word(int(request["evmOwner"], 16))
        wallet = pool.pop("wallet", None)
        if not wallet or wallet["owner"] != owner:
            wallet = dict(
                owner=owner,
                balanceX=100_000_000_000,
                balanceY=200_000_000,
                positions=[],
            )
        if request["op"] == "state":
            return pool | wallet
        if request["op"] != "add" or request["liquidity"] != int(ADD["liquidity"]):
            raise Invalid("Move rejected this request")
        size = request["liquidity"]
        pool.update(head=word(10), version=10, txHash=word(11), nextPositionId=3)
        new_range = dict(lower=ADD["lower"], upper=ADD["upper"], liquidity=size)
        pool["ranges"].append(new_range)
        pool["liquidity"] += size
        wallet["positions"].append(
            dict(
                **new_range,
                positionId=2,
                position=word(12),
                principalX=3159346461,
                principalY=178453,
                owedX=0,
                owedY=0,
                feesX=0,
                feesY=0,
            )
        )
        for token, value in (("X", 3159346462), ("Y", 178454)):
            pool["reserve" + token] += value
            wallet["balance" + token] -= value
        path.write_text(json.dumps(pool | {"wallet": wallet}))
        return pool | wallet


class LiquidityTests(unittest.TestCase):
    service_class = Fixture

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.a, self.b = Account.create(), Account.create()
        self.now = 1_800_000_000
        self.open()

    def open(self):
        self.pool = self.service_class(
            self.tmp.name, BINARY, PACKAGES, ORIGIN, clock=lambda: self.now
        )
        self.addCleanup(self.pool.close)
        self.pool.prewarm()

    def test_authenticated_preview_and_exactly_once_restart(self):
        quote = self.pool.prepare(self.a.address, ADD)
        signed = sign(self.a, quote)
        self.assertEqual(quote["state"]["positions"], [])
        self.assertEqual(quote["typedData"]["domain"]["name"], "Ranvier Liquidity")
        self.assertEqual(quote["preview"]["debitX"], "3159346462")
        self.assertEqual(self.pool.pool_info()["transactions"], [])
        stale = sign(self.b, self.pool.prepare(self.b.address, ADD))
        self.assertEqual(stale["typedData"]["message"]["head"], quote["state"]["head"])
        self.now += 10
        result = self.pool.execute(self.a.address, signed, "add")
        self.assertEqual(result["nonce"], 1)
        self.assertEqual(
            result["positions"][0]["positionId"], quote["preview"]["positionId"]
        )
        event = result["events"][0]
        self.assertEqual(event["debitX"], quote["preview"]["debitX"])
        self.assertEqual(self.pool.receipt(self.a.address, event["id"]), event)
        with self.assertRaisesRegex(Invalid, "not found"):
            self.pool.receipt(self.b.address, event["id"])
        with self.assertRaisesRegex(Invalid, "Stale"):
            self.pool.execute(self.b.address, stale, "stale")
        with self.assertRaisesRegex(Invalid, "Stale"):
            self.pool.execute(self.a.address, signed, "different-key")
        with self.assertRaisesRegex(Invalid, "another request"):
            self.pool.execute(self.a.address, stale, "add")
        self.pool.close()
        self.open()
        self.assertEqual(self.pool.state(self.a.address), result)
        self.now += 86400
        self.assertEqual(self.pool.execute(self.a.address, signed, "add"), result)
        with patch.object(
            self.pool, "_run", side_effect=AssertionError("anonymous VM invocation")
        ):
            public = self.pool.pool_info()
        self.assertEqual(public["stats24h"]["transactions"], 0)
        self.assertEqual(len(public["transactions"]), 1)
        self.assertEqual(len(public["history"]), 2)
        for secret in (
            self.a.address.lower(),
            result["owner"],
            result["positions"][0]["position"],
            "positionId",
            "balanceX",
            "instance",
        ):
            self.assertNotIn(secret, json.dumps(public))

    def test_signature_scope_fields_and_expiry(self):
        quote = self.pool.prepare(self.a.address, ADD)
        signed = sign(self.a, quote)
        with self.assertRaisesRegex(Invalid, "does not belong"):
            self.pool.execute(self.a.address, sign(self.b, quote), "wrong")
        with self.assertRaises(Invalid):
            self.pool.execute(self.b.address, signed, "wrong-wallet")
        with self.assertRaises(Invalid):
            self.pool.execute(
                self.a.address, signed | {"recipient": self.b.address}, "recipient"
            )
        for field, replacement in (
            ("origin", "https://other.app"),
            ("network", "other"),
            ("instance", word(88)),
            ("moveOwner", word(99)),
            ("pool", word(123)),
            ("assetX", word(66)),
            ("positionId", 3),
            ("version", 8),
            ("nonce", 1),
            ("head", word(7)),
            ("lower", -67020),
            ("liquidity", "1"),
            ("creditX", "1"),
            ("expiresAt", self.now + 301),
        ):
            with self.subTest(field=field), self.assertRaises(Invalid):
                changed = deepcopy(signed)
                changed["typedData"]["message"][field] = replacement
                self.pool.execute(self.a.address, changed, "tampered")
        self.now = quote["expiresAt"]
        with self.assertRaisesRegex(Invalid, "expired"):
            self.pool.execute(self.a.address, signed, "late")
        self.assertEqual(self.pool.state(self.a.address)["positions"], [])

    def test_rejected_and_interrupted_actions_cannot_publish_a_snapshot(self):
        quote = self.pool.prepare(self.a.address, ADD)
        altered = deepcopy(quote)
        altered["typedData"]["message"]["debitX"] = "3159346463"
        with self.assertRaisesRegex(Invalid, "differs from"):
            self.pool.execute(self.a.address, sign(self.a, altered), "add")
        signed = sign(self.a, quote)
        with patch.object(
            self.pool, "_response", side_effect=RuntimeError("interrupt")
        ):
            with self.assertRaisesRegex(RuntimeError, "interrupt"):
                self.pool.execute(self.a.address, signed, "add")
        self.pool.close()
        self.open()
        self.assertEqual(self.pool.state(self.a.address), quote["state"])
        self.assertEqual(self.pool.execute(self.a.address, signed, "add")["nonce"], 1)

    def test_owner_only_range_and_positive_amounts(self):
        for request in (
            ADD | {"lower": -66901},
            ADD | {"upper": ADD["lower"]},
            ADD | {"lower": -443640},
            ADD | {"liquidity": True},
            ADD | {"liquidity": "0"},
            ADD | {"liquidity": "60000000000001"},
            ADD | {"recipient": self.b.address},
            ADD | {"evmOwner": self.b.address},
            ADD | {"positionId": 1},
            SWAP | {"amount": "100000000001"},
            SWAP | {"amount": "01"},
            SWAP | {"positionId": 1},
            {"op": "remove", "positionId": 2, "liquidity": "1"},
        ):
            with self.subTest(request=request), self.assertRaises(Invalid):
                self.pool.prepare(self.a.address, request)
        self.assertEqual(self.pool.pool_info()["transactions"], [])


@unittest.skipUnless(
    os.environ.get("RUN_REAL_LIQUIDITY") == "1"
    or BINARY.is_file()
    and (PACKAGES / "native-liquidity").is_dir(),
    "Build the native liquidity VM and packages or set RUN_REAL_LIQUIDITY=1",
)
class NativeLiquidityTests(unittest.TestCase):
    def test_two_wallet_signed_move_lifecycle_and_fee_accounting(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        now = 1_800_000_000
        service = LiquidityService(
            tmp.name, BINARY, PACKAGES, ORIGIN, clock=lambda: now
        )
        self.addCleanup(service.close)
        service.prewarm()
        a, b = Account.create(), Account.create()
        genesis = service.pool_info()
        self.assertAlmostEqual(float(genesis["price"]), 45_000)

        def act(account, request, key):
            nonlocal now
            quote = service.prepare(account.address, request)
            now += 2
            result = service.execute(account.address, sign(account, quote), key)
            receipt = result["events"][0]
            for field, value in quote["preview"].items():
                self.assertEqual(receipt[field], value)
            self.assertNotEqual(result["head"], quote["state"]["head"])
            return result

        # Straddles the opening tick of the real Move pool, -61096.
        band = ADD | dict(lower=-61140, upper=-59940)
        added = act(a, band, "mint")
        position_id = added["positions"][0]["positionId"]
        with self.assertRaisesRegex(Invalid, "does not belong"):
            service.prepare(b.address, dict(op="collect", positionId=position_id))
        act(
            a,
            dict(op="add", positionId=position_id, liquidity="1000000000"),
            "increase",
        )
        sold = act(b, SWAP, "swap")
        self.assertEqual(sold["positions"], [])
        self.assertEqual(sold["stats24h"]["swaps"], 1)
        self.assertEqual(sold["stats24h"]["feeX"], sold["events"][0]["feeX"])
        self.assertEqual(sold["stats24h"]["volumeX"], SWAP["amount"])
        self.assertLess(sold["currentTick"], band["lower"])
        self.assertEqual(sold["liquidity"], genesis["liquidity"])
        position = service.state(a.address)["positions"][0]
        self.assertGreater(int(position["feesX"]), 0)
        removed = act(
            a, dict(op="remove", positionId=position_id, liquidity="3000000000"), "burn"
        )
        debt = removed["positions"][0]
        self.assertEqual(debt["liquidity"], "0")
        self.assertEqual(
            int(debt["owedX"]), int(position["principalX"]) + int(position["feesX"])
        )
        result = act(a, dict(op="collect", positionId=position_id), "collect")
        self.assertEqual(result["events"][0]["feesX"], position["feesX"])
        self.assertEqual(result["events"][0]["principalX"], position["principalX"])
        self.assertEqual(
            int(result["balanceX"]) - int(removed["balanceX"]), int(debt["owedX"])
        )
        self.assertEqual(result["positions"][0]["owedX"], "0")
        self.assertEqual(result["nonce"], 4)
        self.assertEqual(len(result["history"]), 6)
        self.assertEqual(len(result["transactions"]), 5)
        self.assertEqual(service.state(a.address), result)


if __name__ == "__main__":
    unittest.main()
