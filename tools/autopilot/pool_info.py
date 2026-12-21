# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only CLMM analytics for the single protected Native Market position."""

import json
from decimal import Decimal

Q64 = 1 << 64
SCHEMA = """
CREATE TABLE IF NOT EXISTS pool_samples (
    version INTEGER PRIMARY KEY, time INTEGER NOT NULL, price TEXT NOT NULL,
    reserve_x INTEGER NOT NULL, reserve_y INTEGER NOT NULL, liquidity TEXT NOT NULL,
    volume_x INTEGER NOT NULL, output_y INTEGER NOT NULL, fee_x INTEGER, tx_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS pool_sample_time ON pool_samples(time);
"""


def spot(pool):
    """tUSDC (6 decimals) per tBTC (8). Move encodes raw Y/X in address order."""
    if not pool.get("sqrtPriceX64") or "usdcIsX" not in pool:
        return None
    square = Decimal(int(pool["sqrtPriceX64"]) ** 2)
    scale = Decimal(1 << 128)
    return format(100 * (scale / square if pool["usdcIsX"] else square / scale), "f")


def sample(conn, pool, previous, event, version):
    price = spot(pool)
    if price is None:
        return
    swap = event["type"] == "swap"
    fee = 0
    if swap:
        fee = None
        if previous and "feeGrowthInputX64" in previous and "feeGrowthInputX64" in pool:
            growth = (
                int(pool["feeGrowthInputX64"]) - int(previous["feeGrowthInputX64"])
            ) % (1 << 128)
            # Only one fixed seed position. Every charged swap step has the
            # same L. Q64 rounding over the entire tick domain loses <1 atom.
            fee = (growth * int(previous["liquidity"]) + Q64 - 1) // Q64
    conn.execute(
        "INSERT INTO pool_samples VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            version,
            event["time"],
            price,
            pool["usdc"],
            pool["btc"],
            pool["liquidity"],
            event["amount"] if swap else 0,
            event["output"] if swap else 0,
            fee,
            event["txHash"],
        ),
    )


def pool_info(market):
    """Never expose wallet-level events, signatures, vault keys or private balances."""
    with market.lock:
        ledger = market.ledger()
        pool = json.loads(ledger["pool"])
        now = market.now() * 1000
        totals = market.conn.execute(
            """SELECT COUNT(*), COALESCE(SUM(volume_x),0), SUM(fee_x), COUNT(fee_x)
               FROM pool_samples WHERE time > ? AND time <= ? AND volume_x > 0""",
            (now - 86_400_000, now),
        ).fetchone()
        rows = market.conn.execute(
            "SELECT * FROM pool_samples ORDER BY version DESC LIMIT 1000"
        ).fetchall()
    count, volume, fee, known_fees = totals
    history = [
        dict(
            time=row["time"],
            price=row["price"],
            liquidity=row["liquidity"],
            reserveX=str(row["reserve_x"]),
            reserveY=str(row["reserve_y"]),
            volumeX=str(row["volume_x"]),
            feeX=str(row["fee_x"]) if row["fee_x"] is not None else None,
        )
        for row in reversed(rows)
    ]
    transactions = [
        dict(
            time=row["time"],
            op="swap",
            version=row["version"],
            txHash=row["tx_hash"],
            debitX=str(row["volume_x"]),
            creditY=str(row["output_y"]),
            debitY="0",
            creditX="0",
            feeX=str(row["fee_x"]) if row["fee_x"] is not None else None,
        )
        for row in rows
        if row["volume_x"]
    ][:50]
    ranges = []
    if "lower" in pool and "upper" in pool:
        ranges.append({k: pool[k] for k in ("lower", "upper", "liquidity")})
    return {
        **{
            k: pool.get(k)
            for k in (
                "pool",
                "assetX",
                "assetY",
                "usdcIsX",
                "sqrtPriceX64",
                "currentTick",
                "liquidity",
                "round",
            )
        },
        "instance": market.instance,
        "version": ledger["version"],
        "reserveX": str(pool["usdc"]),
        "reserveY": str(pool["btc"]),
        "tickSpacing": pool.get("tickSpacing", 10),
        "feeRate": pool.get("feeRate", 500),
        "price": spot(pool),
        "referencePrice": str(pool["price"]) if pool.get("price") else None,
        "ranges": ranges,
        "historyLimited": len(history) == 1000,
        "history": history,
        "transactions": transactions,
        "stats24h": dict(
            volumeX=str(volume),
            feeX=str(fee or 0) if known_fees == count else None,
            swaps=count,
            transactions=count,
        )
        if history
        else None,
    }
