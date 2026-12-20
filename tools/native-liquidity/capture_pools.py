#!/usr/bin/env -S uv run --offline --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Capture anonymous, read-only demo data from two fresh local Move ledgers.

Run with uv run --offline tools/native-liquidity/capture_pools.py OUTPUT.
Requires the built autopilot and liquidity examples and both sets of native
Move packages. Uses temporary wallets, test credits, the local fixture oracle
and real wall-clock timestamps. No RPC, escrow, existing ledger or wallet is
used. Only the two public pool_info() views and a common capture time survive.
"""

import argparse
from contextlib import closing
import json
from pathlib import Path
import sys
import tempfile
import time

from eth_account import Account
from eth_account.messages import encode_typed_data

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/autopilot"))

from engine import NATIVE, USDC, require  # noqa: E402
from liquidity_service import LiquidityService  # noqa: E402
from native_engine import Market  # noqa: E402


def sign(account, prepared):
    typed = prepared["typedData"]
    signed = account.sign_message(encode_typed_data(full_message=typed))
    return dict(typedData=typed, signature="0x" + signed.signature.hex())


def trade_protected(market, account):
    owner = account.address.lower()
    market.post(owner, "deposits", dict(usdc=1_000 * USDC, btc=0), "local-deposit")
    terms = dict(
        owner=owner,
        action="Grant",
        budget=900,
        daily=900,
        cap=200,
        slippageBps=75,
        duration=1,
    )
    grant = market.post(owner, "mandates/prepare", terms, None)
    state = market.post(owner, "mandates", sign(account, grant), "local-grant")
    for i, amount in enumerate((92, 45, 158, 68, 134, 95)):
        order = dict(
            type="swap",
            amount=amount,
            nonce=state["nonce"],
            actionNonce=state["actionNonce"],
            head=state["head"],
        )
        quote = market.post(owner, "quotes", order, None)
        order.update(
            expectedOutput=quote["output"],
            round=quote["round"],
            quoteExpiresAt=quote["expiresAt"],
        )
        state = market.post(owner, "actions", order, f"local-swap-{i}")
        require(state["events"][0]["ok"], "Protected swap failed")


def exercise_lp(service, accounts):
    service.prewarm()

    def act(signer, **request):
        account = accounts[signer]
        prepared = service.prepare(account.address, request)
        key = f"local-{prepared['state']['nonce']}"
        result = service.execute(account.address, sign(account, prepared), key)
        return result["events"][0]

    # Signer, lower/upper tick and liquidity in billions. The pair uses
    # inverse price ticks: these bands span roughly 55k–100k tUSDC/tBTC.
    bands = (
        (3, -67320, -65940, 21),
        (0, -65400, -63120, 13),
        (1, -65940, -64140, 24),
        (2, -66720, -65400, 31),
        (0, -67560, -66420, 32),
        (2, -67980, -67020, 28),
        (1, -69060, -67800, 17),
        (3, -68580, -66600, 16),
    )
    for i, (signer, lower, upper, size) in enumerate(bands):
        added = act(signer, op="add", lower=lower, upper=upper, liquidity=size * 10**9)
        if i == 0:
            position = added["positionId"]
    for i, amount in enumerate((5_200, 12_500, 3_800, 19_600, 7_400, 10_600, 3_200)):
        act(i % len(accounts), op="swap", amount=amount * USDC)
    act(3, op="remove", positionId=position, liquidity=6_000_000_000)
    collected = act(3, op="collect", positionId=position)
    require(
        int(collected["principalX"]) and int(collected["feesX"]),
        "Expected principal and fees from the active position",
    )


def check_pool(pool, tier, spacing, range_count):
    require((pool["feeRate"], pool["tickSpacing"]) == (tier, spacing), "Wrong tier")
    require(len(pool["ranges"]) == range_count, "Missing Move ranges")
    active = sum(
        int(r["liquidity"])
        for r in pool["ranges"]
        if r["lower"] <= pool["currentTick"] < r["upper"]
    )
    require(active == int(pool["liquidity"]) > 0, "Active liquidity mismatch")
    rows = pool["transactions"]
    swaps = [row for row in rows if row["op"] == "swap"]
    require(
        pool["stats24h"]
        == dict(
            swaps=len(swaps),
            transactions=len(rows),
            volumeX=str(sum(int(s["debitX"]) for s in swaps)),
            feeX=str(sum(int(s["feeX"]) for s in swaps)),
        )
        and len(swaps) >= 5,
        "Trade totals disagree with committed receipts",
    )
    history = pool["history"]
    require(
        len(history) == len(rows) + 1
        and all(
            history[-1][k] == pool[k]
            for k in ("price", "liquidity", "reserveX", "reserveY")
        )
        and history[-1]["time"] <= pool["asOf"],
        "History does not match the captured pool",
    )


def capture(directory):
    trader = Account.create()
    providers = [Account.create() for _ in range(4)]
    with (
        closing(
            Market(directory / "protected", capacity=1, owners=[trader.address])
        ) as market,
        closing(
            LiquidityService(
                directory / "lp",
                NATIVE.with_name("liquidity"),
                ROOT / "target/native-liquidity-packages",
                "https://capture.invalid",
            )
        ) as service,
    ):
        trade_protected(market, trader)
        exercise_lp(service, providers)
        as_of = int(time.time() * 1000)
        protected = dict(market.pool_info(), asOf=as_of)
        lp = dict(service.pool_info(), asOf=as_of)
    check_pool(protected, 500, 10, 1)
    check_pool(lp, 3000, 60, 9)
    data = json.dumps(dict(protected=protected, lp=lp), indent=2) + "\n"
    private = [
        '"owner"',
        '"evmOwner"',
        '"moveOwner"',
        '"agent"',
        '"vault"',
        '"signature"',
        '"position"',
        '"positionId"',
        '"balanceX"',
        '"balanceY"',
        '"fixtureKeys"',
    ]
    for account in [trader, *providers]:
        private.extend((account.address.lower(), account.key.hex()))
    require(
        not any(value in data.lower() for value in map(str.lower, private)),
        "Private field",
    )
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="Destination pool-snapshot.json")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ranvier-capture-") as tmp:
        data = capture(Path(tmp))
    args.output.write_text(data)


if __name__ == "__main__":
    main()
