#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Signed actions and public observations for the isolated 0.30% Move pool."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import tempfile
import threading
import time
from copy import deepcopy
from decimal import Decimal
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_keys.exceptions import BadSignature, ValidationError

from engine import Invalid, digest, encoded, require, uint
from sessions import owner_address

PROFILE = "ranvier-liquidity-v1"
NETWORK = "local-test-only"
OPS = ("add", "remove", "collect", "swap")
TTL = 300
MAX_U64 = (1 << 64) - 1
MAX_POSITION = 60_000_000_000_000
TICK_BOUND = 443_580
EFFECTS = (
    "debitX",
    "debitY",
    "creditX",
    "creditY",
    "principalX",
    "principalY",
    "feesX",
    "feesY",
    "feeX",
)
TYPES = {
    name: [{"name": field, "type": kind} for field, kind in fields]
    for name, fields in {
        "EIP712Domain": (
            ("name", "string"),
            ("version", "string"),
            ("chainId", "uint256"),
            ("salt", "bytes32"),
        ),
        "LiquidityAction": (
            ("owner", "address"),
            ("origin", "string"),
            ("instance", "bytes32"),
            ("network", "string"),
            ("moveOwner", "bytes32"),
            ("pool", "bytes32"),
            ("assetX", "bytes32"),
            ("assetY", "bytes32"),
            ("operation", "string"),
            ("positionId", "uint64"),
            ("newPosition", "bool"),
            ("lower", "int32"),
            ("upper", "int32"),
            ("liquidity", "uint64"),
            ("amount", "uint64"),
            *((field, "uint64") for field in EFFECTS),
            ("expiresAt", "uint64"),
            ("nonce", "uint64"),
            ("version", "uint64"),
            ("head", "bytes32"),
        ),
    }.items()
}


def _amount(value, name, minimum=0, maximum=MAX_U64):
    if isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,38}", value):
        value = int(value)
    return uint(value, name, minimum, maximum)


def _word(value):
    require(
        isinstance(value, str) and re.fullmatch(r"0x[0-9a-f]{64}", value),
        "Invalid native liquidity address or hash",
    )
    return value


def _ticks(data):
    lower, upper = (
        uint(data.get(k), k, -TICK_BOUND, TICK_BOUND) for k in ("lower", "upper")
    )
    require(
        lower < upper and lower % 60 == upper % 60 == 0,
        "Select an ordered range on 60-tick intervals",
    )
    return lower, upper


def _range(data):
    require(isinstance(data, dict), "Invalid native liquidity range")
    lower, upper = _ticks(data)
    return dict(
        lower=lower,
        upper=upper,
        liquidity=str(_amount(data.get("liquidity"), "liquidity")),
    )


def _pool(raw):
    """Whitelist public data: never copy VM owner, position or signer fields."""
    require(
        raw.get("feeRate") == 3000
        and raw.get("tickSpacing") == 60
        and raw.get("symbolX") == "tUSDC"
        and raw.get("decimalsX") == 6
        and raw.get("symbolY") == "tBTC"
        and raw.get("decimalsY") == 8,
        "Unexpected native liquidity market",
    )
    sqrt = _amount(raw.get("sqrtPriceX64"), "sqrt price", 1, (1 << 128) - 1)
    tick = uint(raw.get("currentTick"), "current tick", -443636, 443636)
    require(isinstance(raw.get("ranges"), list), "Missing native liquidity ranges")
    ranges = [_range(item) for item in raw["ranges"]]
    active = sum(int(r["liquidity"]) for r in ranges if r["lower"] <= tick < r["upper"])
    require(
        _amount(raw.get("liquidity"), "active liquidity") == active,
        "Invalid active liquidity",
    )
    return {
        **{k: _word(raw.get(k)) for k in ("pool", "assetX", "assetY")},
        "usdcIsX": True,
        "feeRate": 3000,
        "tickSpacing": 60,
        "sqrtPriceX64": str(sqrt),
        "currentTick": tick,
        "liquidity": str(active),
        "price": format(Decimal(100 << 128) / (sqrt * sqrt), "f"),
        "reserveX": str(_amount(raw.get("reserveX"), "reserve X")),
        "reserveY": str(_amount(raw.get("reserveY"), "reserve Y")),
        "ranges": ranges,
    }


def _wallet(raw):
    require(
        isinstance(raw.get("positions"), list), "Missing native liquidity positions"
    )
    positions = []
    for item in raw["positions"]:
        position = _range(item)
        position.update(
            positionId=uint(item.get("positionId"), "position ID", 2, 128),
            position=_word(item.get("position")),
        )
        for token in "XY":
            for field in ("principal", "owed", "fees"):
                key = field + token
                position[key] = str(_amount(item.get(key), key))
            require(
                int(position["fees" + token]) <= int(position["owed" + token]),
                "Invalid collectible fees",
            )
        positions.append(position)
    return {
        "owner": _word(raw.get("owner")),
        "balanceX": str(_amount(raw.get("balanceX"), "balance X")),
        "balanceY": str(_amount(raw.get("balanceY"), "balance Y")),
        "positions": positions,
    }


def _checkpoint(raw):
    return dict(
        head=_word(raw.get("head")),
        version=uint(raw.get("version"), "version"),
        nextPositionId=uint(raw.get("nextPositionId"), "next position ID", 2, 129),
    )


def _position(state, position_id):
    for position in state["positions"]:
        if position["positionId"] == position_id:
            return position
    raise Invalid("Position does not belong to this wallet")


def _intent(state, body):
    require(isinstance(body, dict), "Invalid liquidity request")
    op = body.get("op")
    require(op in OPS, "Unsupported liquidity operation")
    position_id = uint(body.get("positionId", 0), "position ID", 0, 128)
    new = op == "add" and position_id == 0
    liquidity = amount = lower = upper = 0
    if op == "swap":
        require(body.keys() <= {"op", "amount"}, "Swap accepts only the tUSDC amount")
        amount = _amount(body.get("amount"), "swap amount", 1, 100_000_000_000)
        require(amount <= int(state["balanceX"]), "Insufficient tUSDC balance")
    else:
        allowed = {"op", "positionId", "lower", "upper"}
        if op != "collect":
            allowed.add("liquidity")
            liquidity = _amount(body.get("liquidity"), "liquidity", 1, MAX_POSITION)
        require(body.keys() <= allowed, "Invalid liquidity fields")
        if new:
            position_id = state["nextPositionId"]
            require(
                len(state["positions"]) < 16 and position_id <= 128,
                "Position limit reached",
            )
            lower, upper = _ticks(body)
        else:
            position = _position(state, position_id)
            lower, upper = position["lower"], position["upper"]
            if "lower" in body or "upper" in body:
                require(_ticks(body) == (lower, upper), "Position range cannot change")
            current = int(position["liquidity"])
            if op == "add":
                require(current + liquidity <= MAX_POSITION, "Position limit reached")
            elif op == "remove":
                require(
                    liquidity <= current, "Cannot remove more than the position holds"
                )
            else:
                require(
                    int(position["owedX"]) or int(position["owedY"]),
                    "Nothing to collect",
                )
    return dict(
        op=op,
        positionId=position_id,
        newPosition=new,
        lower=lower,
        upper=upper,
        liquidity=str(liquidity),
        amount=str(amount),
    )


def _vm_action(owner, intent, now, limits=None):
    # The second execution uses the exact signed wallet deltas / burn proceeds
    # as Move limits. All transfers go to or from the VM's fixed owner.
    op = intent["op"]
    request = dict(
        op=op,
        evmOwner=owner,
        timestamp=now,
        positionId=0 if intent["newPosition"] else intent["positionId"],
    )
    if op in ("add", "remove"):
        request["liquidity"] = int(intent["liquidity"])
    if op == "add":
        request.update(
            lower=intent["lower"],
            upper=intent["upper"],
            maxX=int(limits["debitX"]) if limits else MAX_U64,
            maxY=int(limits["debitY"]) if limits else MAX_U64,
        )
    elif op == "remove":
        request.update(
            minX=int(limits["principalX"]) if limits else 0,
            minY=int(limits["principalY"]) if limits else 0,
        )
    elif op == "swap":
        request.update(
            amount=int(intent["amount"]), minY=int(limits["creditY"]) if limits else 1
        )
    return request


def _effects(before, after, intent, raw):
    require(
        all(before[k] == after[k] for k in ("owner", "pool", "assetX", "assetY")),
        "Native liquidity identity changed",
    )
    require(
        after["version"] > before["version"]
        and after["head"] != before["head"]
        and after["nextPositionId"]
        == before["nextPositionId"] + int(intent["newPosition"]),
        "Invalid native liquidity transition",
    )
    op = intent["op"]
    values = dict.fromkeys(EFFECTS, 0)
    for token in "XY":
        delta = int(after["balance" + token]) - int(before["balance" + token])
        require(
            int(after["reserve" + token]) == int(before["reserve" + token]) - delta,
            "Wallet and pool balance changes disagree",
        )
        values["credit" + token], values["debit" + token] = (
            max(0, delta),
            max(0, -delta),
        )
    if op == "swap":
        require(
            values["debitX"] == int(intent["amount"]) and values["creditY"] > 0,
            "Swap did not fill the exact amount",
        )
        values["feeX"] = _amount(raw.get("feeX"), "swap fee", 1, values["debitX"])
    else:
        pid = intent["positionId"]
        prior = {} if intent["newPosition"] else _position(before, pid)
        result = _position(after, pid)
        change = int(intent["liquidity"]) * (-1 if op == "remove" else 1)
        require(
            (not prior or prior["position"] == result["position"])
            and _ticks(result) == _ticks(intent)
            and int(result["liquidity"]) == int(prior.get("liquidity", 0)) + change,
            "Native position differs from review",
        )
        for token in "XY":
            debit = values["debit" + token]
            credit = values["credit" + token]
            owed = int(prior.get("owed" + token, 0))
            fees = int(prior.get("fees" + token, 0))
            remaining = int(result["owed" + token])
            earned = int(result["fees" + token])
            if op == "collect":
                require(
                    credit == owed and debit == remaining == 0, "Unexpected collection"
                )
                values["principal" + token] = owed - fees
                values["fees" + token] = fees
            elif op == "remove":
                require(
                    credit == debit == 0 and remaining >= owed and earned == fees,
                    "Unexpected removed principal",
                )
                values["principal" + token] = remaining - owed
            else:
                require(
                    credit == 0 and remaining == owed and earned == fees,
                    "Unexpected liquidity deposit",
                )
                values["principal" + token] = debit
    return {k: str(v) for k, v in values.items()}


def _point(pool, timestamp, volume=0, fee=0):
    return {
        "time": timestamp,
        "volumeX": str(volume),
        "feeX": str(fee),
        **{k: pool[k] for k in ("price", "reserveX", "reserveY", "liquidity")},
    }


class LiquidityService:
    """A single shared local ledger. SQLite commits the VM bytes and log together."""

    def __init__(
        self, data: Path, binary: Path, packages: Path, origin: str, *, clock=time.time
    ):
        require(isinstance(origin, str) and origin, "Invalid origin")
        self.data = Path(data).resolve()
        self.data.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.binary, self.packages = Path(binary).resolve(), Path(packages).resolve()
        self.origin, self.clock, self.lock = origin, clock, threading.RLock()
        self.conn = sqlite3.connect(
            self.data / "liquidity.sqlite", check_same_thread=False, timeout=60
        )
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS market(
                id INTEGER PRIMARY KEY CHECK(id=1), instance TEXT NOT NULL,
                ledger BLOB NOT NULL, pool TEXT NOT NULL, checkpoint TEXT NOT NULL, genesis TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY, owner TEXT NOT NULL, key TEXT NOT NULL, digest TEXT NOT NULL,
                time INTEGER NOT NULL, swap INTEGER NOT NULL, volume INTEGER NOT NULL, fee INTEGER NOT NULL,
                point TEXT NOT NULL, receipt TEXT NOT NULL, response TEXT,
                UNIQUE(owner,key));
            CREATE INDEX IF NOT EXISTS liquidity_owner ON events(owner,id);
            CREATE INDEX IF NOT EXISTS liquidity_time ON events(time);
        """)

    def capabilities(self):
        return dict(
            profile=PROFILE,
            enabled=self.binary.is_file()
            and os.access(self.binary, os.X_OK)
            and self.packages.is_dir(),
            operations=list(OPS),
            proof="none",
            settlement=NETWORK,
            pair=["tUSDC", "tBTC"],
            feePpm=3000,
            tickSpacing=60,
        )

    def close(self):
        self.conn.close()

    def _now(self):
        return uint(int(self.clock()), "clock")

    def _run(self, directory, request):
        require(self.capabilities()["enabled"], "Native liquidity is not enabled")
        try:
            proc = subprocess.run(
                [self.binary, directory, self.packages],
                input=encoded(request),
                text=True,
                capture_output=True,
                check=True,
                timeout=120,
            )
            raw = json.loads(proc.stdout)
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            raise Invalid("Native liquidity execution failed") from error
        require(
            isinstance(raw, dict)
            and "error" not in raw
            and raw.get("initialized") is True,
            "Move rejected the liquidity request. Check your balances, range and amount.",
        )
        return raw

    def prewarm(self):
        with self.lock, self.conn:
            self.conn.execute("BEGIN IMMEDIATE")
            if self.conn.execute("SELECT 1 FROM market").fetchone():
                return
            with tempfile.TemporaryDirectory(dir=self.data) as tmp:
                raw = self._run(tmp, {"op": "genesis"})
                pool = _pool(raw)
                self.conn.execute(
                    "INSERT INTO market VALUES(1,?,?,?,?,?)",
                    (
                        "0x" + os.urandom(32).hex(),
                        (Path(tmp) / "ledger.bcs").read_bytes(),
                        encoded(pool),
                        encoded(_checkpoint(raw)),
                        encoded(_point(pool, self._now() * 1000)),
                    ),
                )

    def _market(self):
        row = self.conn.execute(
            "SELECT instance,pool,checkpoint,genesis FROM market"
        ).fetchone()
        require(row is not None, "Liquidity pool needs initialization")
        return row

    def _analytics(self, row):
        now = self._now() * 1000
        stats = self.conn.execute(
            """
            SELECT COUNT(*) AS transactions, COALESCE(SUM(swap),0) AS swaps,
                   COALESCE(SUM(volume),0) AS volume, COALESCE(SUM(fee),0) AS fee
            FROM events WHERE time > ? AND time <= ?
        """,
            (now - 86_400_000, now),
        ).fetchone()
        history, transactions = [], []
        for item in self.conn.execute(
            "SELECT point,receipt FROM events ORDER BY id DESC LIMIT 512"
        ):
            history.append(json.loads(item["point"]))
            if len(transactions) < 100:
                event = json.loads(item["receipt"])
                transactions.append(
                    {
                        k: event[k]
                        for k in (
                            "time",
                            "op",
                            "txHash",
                            "version",
                            "lower",
                            "upper",
                            "liquidity",
                            "amount",
                            *EFFECTS,
                        )
                    }
                )
        limited = len(history) == 512
        if not limited:
            history.append(json.loads(row["genesis"]))
        return dict(
            historyLimited=limited,
            history=history[::-1],
            transactions=transactions,
            stats24h=dict(
                volumeX=str(stats["volume"]),
                feeX=str(stats["fee"]),
                swaps=stats["swaps"],
                transactions=stats["transactions"],
            ),
        )

    def pool_info(self):
        """Anonymous reads use committed observations only, without running the VM."""
        with self.lock, self.conn:
            self.conn.execute("BEGIN")
            row = self._market()
            return json.loads(row["pool"]) | self._analytics(row)

    def _state(self, owner, tmp):
        row = self._market()
        ledger = self.conn.execute("SELECT ledger FROM market").fetchone()[0]
        (Path(tmp) / "ledger.bcs").write_bytes(ledger)
        raw = self._run(tmp, {"op": "state", "evmOwner": owner})
        pool, checkpoint = _pool(raw), _checkpoint(raw)
        require(
            pool == json.loads(row["pool"])
            and checkpoint == json.loads(row["checkpoint"]),
            "Local pool no longer matches its committed snapshot",
        )
        nonce = self.conn.execute(
            "SELECT COUNT(*) FROM events WHERE owner=?", (owner,)
        ).fetchone()[0]
        return dict(
            **pool,
            **checkpoint,
            **_wallet(raw),
            evmOwner=owner,
            instance=row["instance"],
            profile=PROFILE,
            nonce=nonce,
        )

    def _response(self, state):
        events = [
            json.loads(item[0])
            for item in self.conn.execute(
                "SELECT receipt FROM events WHERE owner=? ORDER BY id DESC LIMIT 100",
                (state["evmOwner"],),
            )
        ]
        return dict(**state, **self._analytics(self._market()), events=events)

    def state(self, owner):
        owner = owner_address(owner)
        with self.lock, self.conn, tempfile.TemporaryDirectory(dir=self.data) as tmp:
            self.conn.execute("BEGIN")
            return self._response(self._state(owner, tmp))

    def receipt(self, owner, index):
        owner = owner_address(owner)
        index = uint(index, "receipt", 1)
        with self.lock:
            row = self.conn.execute(
                "SELECT receipt FROM events WHERE owner=? AND id=?", (owner, index)
            ).fetchone()
            require(row is not None, "Receipt not found")
            return json.loads(row[0])

    def _typed(self, state, intent, effects, expires):
        message = dict(
            owner=state["evmOwner"],
            origin=self.origin,
            instance=state["instance"],
            network=NETWORK,
            moveOwner=state["owner"],
            pool=state["pool"],
            assetX=state["assetX"],
            assetY=state["assetY"],
            operation=intent["op"],
            **{k: v for k, v in intent.items() if k != "op"},
            **effects,
            expiresAt=expires,
            nonce=state["nonce"],
            version=state["version"],
            head=state["head"],
        )
        return {
            "domain": dict(
                name="Ranvier Liquidity", version="1", chainId=1, salt=state["instance"]
            ),
            "primaryType": "LiquidityAction",
            "types": deepcopy(TYPES),
            "message": message,
        }

    def _apply(self, tmp, state, intent, now, limits=None):
        request = _vm_action(state["evmOwner"], intent, now, limits)
        raw = self._run(tmp, request)
        pool, checkpoint = _pool(raw), _checkpoint(raw)
        result = dict(
            state, **pool, **checkpoint, **_wallet(raw), nonce=state["nonce"] + 1
        )
        effects = _effects(state, result, intent, raw)
        return result, effects, _word(raw.get("txHash")), pool, checkpoint

    def prepare(self, owner, body):
        owner = owner_address(owner)
        with self.lock, self.conn, tempfile.TemporaryDirectory(dir=self.data) as tmp:
            self.conn.execute("BEGIN")
            state = self._state(owner, tmp)
            intent = _intent(state, body)
            now = self._now()
            _, effects, _, _, _ = self._apply(tmp, state, intent, now)
            return dict(
                typedData=self._typed(state, intent, effects, now + TTL),
                expiresAt=now + TTL,
                state=self._response(state),
                preview=intent | effects,
            )

    def _verify(self, state, body, now):
        typed = body["typedData"]
        message = typed.get("message")
        require(isinstance(message, dict), "Missing signed liquidity message")
        stale = "Stale, altered or cross-pool signature"
        require(
            message.get("head") == state["head"]
            and message.get("version") == state["version"]
            and message.get("nonce") == state["nonce"],
            stale,
        )
        expires = uint(message.get("expiresAt"), "expiry")
        require(now < expires <= now + TTL, "Liquidity request expired or invalid")
        op = message.get("operation")
        request = dict(op=op)
        if op == "swap":
            request.update(amount=message.get("amount"))
        else:
            request.update(
                positionId=0
                if message.get("newPosition")
                else message.get("positionId"),
                lower=message.get("lower"),
                upper=message.get("upper"),
            )
            if op != "collect":
                request.update(liquidity=message.get("liquidity"))
        intent = _intent(state, request)
        effects = {k: str(_amount(message.get(k), k)) for k in EFFECTS}
        expected = self._typed(state, intent, effects, expires)
        require(encoded(typed) == encoded(expected), stale)
        try:
            signer = Account.recover_message(
                encode_typed_data(full_message=expected), signature=body["signature"]
            )
        except (BadSignature, ValidationError, ValueError, TypeError):
            raise Invalid("Invalid authorization") from None
        require(
            signer.lower() == state["evmOwner"],
            "Signature does not belong to this owner",
        )
        return intent, effects, expires

    def execute(self, owner, body, key):
        owner = owner_address(owner)
        require(
            isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", key),
            "Invalid idempotency key",
        )
        require(
            isinstance(body, dict)
            and body.keys() == {"typedData", "signature"}
            and isinstance(body["typedData"], dict),
            "Invalid signed liquidity request",
        )
        require(
            isinstance(body["signature"], str)
            and re.fullmatch(r"0x[0-9a-fA-F]{130}", body["signature"]),
            "Invalid signature",
        )
        request_hash = digest(body)
        with self.lock, self.conn, tempfile.TemporaryDirectory(dir=self.data) as tmp:
            # Serialize even across two processes before reading the signed head.
            self.conn.execute("BEGIN IMMEDIATE")
            saved = self.conn.execute(
                "SELECT digest,response FROM events WHERE owner=? AND key=?",
                (owner, key),
            ).fetchone()
            if saved:
                require(
                    saved["digest"] == request_hash,
                    "Idempotency key was used for another request",
                )
                return json.loads(saved["response"])
            state = self._state(owner, tmp)
            now = self._now()
            intent, limits, expires = self._verify(state, body, now)
            result, effects, tx, pool, checkpoint = self._apply(
                tmp, state, intent, now, limits
            )
            require(
                effects == limits, "Liquidity result differs from the signed preview"
            )
            require(self._now() < expires, "Signed liquidity request expired")
            self.conn.execute(
                "UPDATE market SET ledger=?,pool=?,checkpoint=? WHERE id=1",
                (
                    (Path(tmp) / "ledger.bcs").read_bytes(),
                    encoded(pool),
                    encoded(checkpoint),
                ),
            )
            volume, fee = int(intent["amount"]), int(effects["feeX"])
            point = _point(pool, now * 1000, volume, fee)
            event = dict(
                **intent,
                **effects,
                time=point["time"],
                txHash=tx,
                version=result["version"],
            )
            event["id"] = self.conn.execute(
                """
                INSERT INTO events(owner,key,digest,time,swap,volume,fee,point,receipt)
                VALUES(?,?,?,?,?,?,?,?,?)
            """,
                (
                    owner,
                    key,
                    request_hash,
                    point["time"],
                    intent["op"] == "swap",
                    volume,
                    fee,
                    encoded(point),
                    "",
                ),
            ).lastrowid
            self.conn.execute(
                "UPDATE events SET receipt=? WHERE id=?", (encoded(event), event["id"])
            )
            response = self._response(result)
            self.conn.execute(
                "UPDATE events SET response=? WHERE id=?",
                (encoded(response), event["id"]),
            )
            return response
