# SPDX-License-Identifier: AGPL-3.0-or-later
"""One ordered Move state for the RVNM market. Wallet sessions never select a VM path."""

from contextlib import contextmanager
import fcntl
import hashlib
import json
import logging
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import tempfile
import threading
import time

from eth_account import Account
from engine import NATIVE, ROOT, USDC, Invalid, digest, encoded, hexword, require, uint
from native_policy import (
    OPENING_PRICE,
    mandate,
    minimum,
    read_reports,
    signed_request,
    test_reports,
    verified_reports,
    withdrawal,
)
from sessions import owner_address
import pool_info

PROFILE = "native-market-v1"
PACKAGES = ROOT / "target/native-market-packages"
MAKER = "0x" + "01" * 20
SEED = (1_000_000 * USDC, 1_250_000_000)
FILES = ("ledger-head.bcs", "meta.json", "native-identities.json")
EVIDENCE = ("parent.bcs", "batch.bcs", "signed-transaction.bcs", "output.bcs", "receipt.json")
FIELDS = (
    "owner",
    "vault",
    "agent",
    "usdc",
    "btc",
    "budget",
    "cap",
    "daily",
    "used",
    "dayUsed",
    "dayStartsAt",
    "slippageBps",
    "expiresAt",
    "epoch",
    "nonce",
    "actionNonce",
    "withdrawNonce",
    "enabled",
)
CODES = {
    4: "E_TIMESTAMP",
    5: "E_DEPOSIT",
    6: "E_NONCE",
    7: "E_SIGNATURE",
    8: "E_POLICY",
    9: "E_AGENT",
    10: "E_MANDATE_EXPIRED",
    11: "E_CAPABILITY_REVOKED",
    12: "E_SLIPPAGE",
    13: "E_ORACLE",
    14: "E_PRICE",
    15: "E_BALANCE",
    16: "E_WITHDRAW",
    17: "E_MARKET",
    18: "E_TRADE_CAP",
    19: "E_DAILY_CAP",
    20: "E_BUDGET_EXHAUSTED",
}
KINDS = {"deposit": 1, "grant": 2, "revoke": 3, "swap": 4, "withdraw": 5}
MAX_WAITING = 16  # NativeStrategy.MAX_ANCHORS
SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
CREATE TABLE IF NOT EXISTS ledger(id INTEGER PRIMARY KEY CHECK(id=1), config TEXT NOT NULL, head TEXT NOT NULL,
    version INTEGER NOT NULL, pool TEXT, deposits INTEGER NOT NULL DEFAULT 0, last_time INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS vm(name TEXT PRIMARY KEY, contents BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS owners(owner TEXT PRIMARY KEY, slot INTEGER UNIQUE NOT NULL, snapshot TEXT NOT NULL,
    automatic INTEGER NOT NULL DEFAULT 0, cadence INTEGER NOT NULL DEFAULT 60, due INTEGER,
    size INTEGER, target INTEGER, error TEXT);
CREATE TABLE IF NOT EXISTS requests(owner TEXT NOT NULL, id TEXT NOT NULL, digest TEXT NOT NULL, result INTEGER,
    PRIMARY KEY(owner,id));
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, owner TEXT NOT NULL, payload TEXT NOT NULL,
    proof TEXT NOT NULL, deposit_tx TEXT UNIQUE, batch INTEGER);
CREATE INDEX IF NOT EXISTS by_wallet ON events(owner,id);
CREATE TABLE IF NOT EXISTS inputs(event INTEGER NOT NULL, name TEXT NOT NULL, contents BLOB NOT NULL,
    PRIMARY KEY(event,name));
CREATE TABLE IF NOT EXISTS batches(id INTEGER PRIMARY KEY, first_event INTEGER UNIQUE NOT NULL,
    last_event INTEGER UNIQUE NOT NULL, digest TEXT UNIQUE NOT NULL, status TEXT NOT NULL, details TEXT NOT NULL);
"""


def abort_code(tx, action):
    if tx["ok"]:
        return "OK"
    if "native_market" not in (tx.get("abortModule") or ""):
        return "E_POOL_PRICE" if "pool" in (tx.get("abortModule") or "") else tx["code"]
    code = tx["code"].removeprefix("move_abort:")
    if action == "transfer" and code == "8":
        return "E_OUTBOUND_TRANSFER"
    return CODES.get(int(code), tx["code"]) if code.isdigit() else tx["code"]


class WalletView:
    def __init__(self, market, owner):
        self.market, self.owner = market, owner

    def state(self):
        return self.market.state(self.owner)

    def receipt(self, index):
        return self.market.receipt(self.owner, index)

    def chain_evidence(self, index):
        event = self.receipt(index)
        proof = event["proof"]
        require(proof["status"] in ("proven", "included", "settled"), "No verified proof for this receipt")
        digest = proof["statementSha256"]
        require(re.fullmatch("[0-9a-f]{64}", digest), "Invalid evidence identifier")
        directory = self.market.data / "proofs" / digest / "verified"
        statement = (directory / "public-values.bin").read_bytes()
        seal = (directory / "solidity-proof.bin").read_bytes()
        require(
            hashlib.sha256(statement).hexdigest() == digest
            and hashlib.sha256(seal).hexdigest() == proof["proofSha256"],
            "Changed proof files",
        )
        pos = 112 + (index - proof["firstEvent"]) * 117
        require(
            pos >= 112 and statement[pos + 53 : pos + 85] == bytes.fromhex(event["txHash"][2:]),
            "Unrelated proof",
        )
        return dict(
            profile=PROFILE,
            receipt=event,
            chainId=self.market.escrow.info["chainId"],
            escrow=self.market.escrow.info["escrow"],
            verifier=self.market.escrow.info["verifier"],
            publicValues="0x" + statement.hex(),
            solidityProof="0x" + seal.hex(),
        )


class Market:
    """SQLite is the commit point for state, exact witness, event and next proof work."""

    extra_routes = ("deposits", "withdrawals/prepare", "withdrawals")

    def __init__(
        self,
        data,
        binary=NATIVE,
        packages=PACKAGES,
        *,
        capacity=8,
        maker=MAKER,
        owners=(),
        escrow=False,
        reporter_addresses=(),
        prices=None,
        clock=time.time,
    ):
        self.data = Path(data).resolve()
        self.data.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(
            not (self.data / "autopilot.sqlite").exists() and not (self.data / "vaults").exists(),
            "Use a new Native Market directory",
        )
        self.binary, self.packages = Path(binary).resolve(), Path(packages).resolve()
        self.lock = threading.RLock()
        self.lease = (self.data / "native.lock").open("a")
        fcntl.flock(self.lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.clock, self.escrow, self.prices = clock, None, prices
        # The proof worker lowers the limit if its proofs are slow, and halts the market when it stops on an error.
        self.waiting_limit, self.halted = MAX_WAITING, False
        self.capacity = uint(capacity, "capacity", 1, 15)
        self.maker = owner_address(maker)
        self.allow = tuple(sorted(owner_address(a) for a in owners))
        require(
            self.maker not in self.allow and len(set(self.allow)) == len(self.allow) <= capacity,
            "Invalid owner roster",
        )
        self.mode = "escrow" if escrow else "local"
        require(not escrow or self.allow, "Escrow requires an explicit owner roster")
        reporters = [owner_address(a) for a in reporter_addresses]
        require(
            (not reporters and not prices) or (len(set(reporters)) == len(reporters) == 3 and prices),
            "Provide a file with reports and three unique reporters, or use the test fixture",
        )
        self.conn = sqlite3.connect(self.data / "native.sqlite", timeout=30, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        try:
            self.conn.executescript(SCHEMA + pool_info.SCHEMA)
            with self.write():
                config = dict(
                    profile=PROFILE,
                    mode=self.mode,
                    capacity=self.capacity,
                    maker=self.maker,
                    owners=list(self.allow),
                    externalReporters=reporters,
                )
                row = self.conn.execute("SELECT config FROM ledger").fetchone()
                if not row:
                    self._init(config)
                self.config = json.loads(self.ledger()["config"])
                require(
                    all(self.config[k] == v for k, v in config.items()),
                    "Restart with original market configuration",
                )
                self.instance = self.config["instance"]
                # Ledgers created before this field opened their pool at 80,000.
                self.opening_price = self.config.get("openingPrice", 80_000)
                if self.mode == "local" and self.ledger()["deposits"] == 0:
                    self._deposit(self.maker, 1, *SEED, self.now())
        except BaseException:
            self.close()
            raise

    def close(self):
        self.conn.close()
        self.lease.close()

    @contextmanager
    def write(self):
        with self.lock, self.conn:
            self.conn.execute("BEGIN IMMEDIATE")
            yield

    def ledger(self):
        return self.conn.execute("SELECT * FROM ledger").fetchone()

    def _init(self, config):
        instance = "0x" + secrets.token_hex(32)
        keys = [] if self.prices else [secrets.token_hex(32) for _ in range(3)]
        reporters = config["externalReporters"] or [Account.from_key(k).address.lower() for k in keys]
        result, _ = self.vm(
            dict(
                op="native_init",
                instance=instance,
                maker=self.maker,
                capacity=self.capacity,
                reporters=reporters,
                timestamp=0,
            )
        )
        root, version = hexword(result["head"]), result["version"]
        require(
            result["instance"] == instance and len(set(result["agents"])) == self.capacity,
            "Native genesis identity mismatch",
        )
        genesis = {
            **config,
            "instance": instance,
            "reporters": reporters,
            "fixtureKeys": keys,
            "openingPrice": OPENING_PRICE,
            "genesisRoot": root,
            "genesisVersion": version,
            "agents": result["agents"],
        }
        self.conn.execute(
            "INSERT INTO ledger(id,config,head,version) VALUES(1,?,?,?)", (encoded(genesis), root, version)
        )
        for owner in self.allow:
            self._register(owner)

    def _register(self, owner):
        row = self.conn.execute("SELECT * FROM owners WHERE owner=?", (owner,)).fetchone()
        if row:
            return row
        require(self.permitted(owner), "Wallet is not part of this deployment")
        slot = self.conn.execute("SELECT COUNT(*) FROM owners").fetchone()[0]
        require(slot < self.capacity, "All private test vault slots are in use")
        self.conn.execute("INSERT INTO owners(owner,slot,snapshot) VALUES(?,?,?)", (owner, slot, "{}"))
        return self.conn.execute("SELECT * FROM owners WHERE owner=?", (owner,)).fetchone()

    def permitted(self, owner):
        return (
            owner_address(owner) == owner
            and owner != self.maker
            and int(owner, 16) != 0
            and (not self.allow or owner in self.allow)
        )

    def vm(self, request, *, preview=False):
        with tempfile.TemporaryDirectory(dir=self.data, prefix=".vm-") as tmp:
            directory = Path(tmp)
            vm_dir = directory / "native-market"
            vm_dir.mkdir(mode=0o700)
            files = dict(self.conn.execute("SELECT name,contents FROM vm"))
            if request["op"] != "native_init":
                require(set(files) == set(FILES), "Missing persistent VM files")
                for name in FILES:
                    (vm_dir / name).write_bytes(files[name])
            proc = subprocess.run(
                [self.binary, directory, self.packages],
                input=encoded(request),
                capture_output=True,
                text=True,
                timeout=120,
                check=True,
            )
            result = json.loads(proc.stdout)
            if "error" in result:
                raise RuntimeError("Native executor: " + result["error"][:350])
            require(result["profile"] == "ranvier-native-market-v1", "Unexpected native profile")
            if preview or request["op"] == "native_state":
                return result, {}
            sealed = {}
            if request["op"] != "native_init":
                source = directory / "receipts" / request["id"]
                sealed = {name: (source / name).read_bytes() for name in EVIDENCE}
                tx = result["receipt"]
                require(
                    tx["id"] == request["id"]
                    and tx["txHash"] == "0x" + hashlib.sha256(sealed["signed-transaction.bcs"]).hexdigest(),
                    "Wrong signed transaction",
                )
            for name in FILES:
                self.conn.execute(
                    "INSERT OR REPLACE INTO vm VALUES(?,?)", (name, (vm_dir / name).read_bytes())
                )
            return result, sealed

    def now(self):
        return self.escrow.now() if self.escrow else int(self.clock())

    def _reports(self, now):
        previous = json.loads(self.ledger()["pool"])["round"]
        if self.prices:
            report = read_reports(self.prices)
        else:
            report = test_reports(
                self.config["fixtureKeys"], self.instance, previous + 1, now, self.opening_price
            )
        price = verified_reports(report, self.instance, self.config["reporters"], previous, now)
        return report, price

    def _snapshot(self, owner, now):
        row = self._register(owner)
        state = json.loads(row["snapshot"])
        if not state:
            state, _ = self.vm(dict(op="native_state", owner=owner, slot=row["slot"], timestamp=now))
            require(
                hexword(state["head"]) == self.ledger()["head"]
                and state["version"] == self.ledger()["version"],
                "Move VM and journal disagree",
            )
            state = {k: state[k] for k in FIELDS}
            self.conn.execute("UPDATE owners SET snapshot=? WHERE owner=?", (encoded(state), owner))
        state["instance"] = self.instance
        if not state["nonce"]:
            state.update(budget=1000, cap=100, daily=500, slippageBps=50)
        if now // 86400 > state["dayStartsAt"] // 86400:
            state["dayUsed"] = 0
        require(
            state["agent"] == self.config["agents"][row["slot"]] and state["owner"] == owner,
            "Wallet agent identity changed",
        )
        return state

    def _chain(self, owner):
        if self.escrow:
            chain = self.escrow.state(owner)
            chain["claims"] = [dict(c, paid=False) for c in chain["claimable"].pop("claims", [])]
            return chain
        require(self.mode == "local", "Escrow is not connected")
        claims = []
        for (item,) in self.conn.execute(
            "SELECT payload FROM events WHERE owner=? AND json_extract(payload,'$.type')='withdraw'", (owner,)
        ):
            ev = json.loads(item)
            if ev["ok"]:
                claims.append(dict(nonce=ev["index"], usdc=ev["amount"], btc=ev["output"], paid=False))
        return dict(
            chainId=None,
            escrow=None,
            usdcToken=None,
            btcToken=None,
            frozen=False,
            settled={"usdc": 0, "btc": 0},
            claims=claims,
            claimable={k: sum(c[k] for c in claims) for k in ("usdc", "btc")},
        )

    @staticmethod
    def _public_event(row):
        return {"id": row["id"], **json.loads(row["payload"]), "proof": json.loads(row["proof"])}

    def state(self, owner):
        with self.write():
            now = self.now()
            head = self.ledger()
            if not head["pool"] and self.escrow and not self.escrow.state(self.maker)["frozen"]:
                self._sync()
                head = self.ledger()
            require(head["pool"], "Waiting for the first finalized maker deposit")
            state = self._snapshot(owner, now)
            row = self._register(owner)
            market = json.loads(head["pool"])
            try:
                _, price = self._reports(now)
                valid = True
            except (Invalid, OSError, ValueError, TypeError):
                price = market.get("price", self.opening_price)
                valid = False
            pending = self.conn.execute(
                "SELECT count(*) FROM events WHERE owner=? AND json_extract(proof,'$.status') NOT IN ('settled','executed')",
                (owner,),
            ).fetchone()[0]
            chain = self._chain(owner)
            events = self.conn.execute(
                "SELECT * FROM events WHERE owner=? ORDER BY id DESC LIMIT 100", (owner,)
            ).fetchall()
            return {
                **state,
                "head": head["head"],
                "instance": self.instance,
                "profile": PROFILE,
                "market": {
                    **market,
                    **chain,
                    "mode": self.mode,
                    "revision": head["version"],
                    "price": price,
                    "priceSource": "signed" if self.prices else "fixture",
                    "priceValid": valid,
                    "pending": pending,
                    "settlementPending": self._blocked(),
                },
                "automatic": bool(row["automatic"]),
                "intervalSeconds": row["cadence"],
                "orderUSDC": row["size"] or state["cap"],
                "targetBtc": row["target"],
                "nextRun": row["due"],
                "agentError": row["error"],
                "events": [self._public_event(e) for e in events],
            }

    def pool_info(self):
        return pool_info.pool_info(self)

    def receipt(self, owner, index):
        with self.lock:
            row = self.conn.execute("SELECT * FROM events WHERE id=? AND owner=?", (index, owner)).fetchone()
            require(row is not None, "Receipt not found")
            return self._public_event(row)

    def engine_for(self, owner):
        require(self.permitted(owner), "Wallet not registered for this market")
        return WalletView(self, owner)

    def _execute(
        self, owner, action, request, now, *, preview=False, automatic=False, deposit_tx=None, expected=None
    ):
        head = self.ledger()
        require(now >= head["last_time"], "Clock regressed")
        maker = owner == self.maker
        slot = 0 if maker else self._register(owner)["slot"]
        before = {} if maker else self._snapshot(owner, now)
        request = {**request, "owner": owner, "slot": slot, "id": secrets.token_hex(32), "timestamp": now}
        data, sealed = self.vm(request, preview=preview)
        tx = data["receipt"]
        success = tx["ok"]
        require(
            data["instance"] == self.instance
            and data["owner"] == owner
            and data["agent"] == self.config["agents"][slot]
            and data["version"] == head["version"] + 1
            and tx["parentVersion"] == head["version"]
            and hexword(tx["preRoot"]) == head["head"]
            and hexword(tx["postRoot"]) == hexword(data["head"])
            and tx["executedAt"] == now,
            "Move head or signer changed",
        )
        after = {k: data[k] for k in FIELDS}
        if now // 86400 > after["dayStartsAt"] // 86400:
            after["dayUsed"] = 0
        pool = data["market"]
        require(
            isinstance(pool.get("pool"), str) and pool["usdc"] > 0 and pool["btc"] > 0,
            "Missing shared pool or reserves",
        )
        pair = (0, 0)
        index = 0
        if success:
            effect = tx["effect"]
            require(
                action in KINDS
                and effect["kind"] == KINDS[action]
                and effect["instance"] == self.instance
                and effect["owner"] == owner
                and effect["timestamp"] == now,
                "Unexpected Move effect",
            )
            if action in ("deposit", "withdraw"):
                pair = (request["usdc"], request["btc"])
                index = request["index"] if action == "deposit" else request["nonce"]
                if not maker:
                    sign = 1 if action == "deposit" else -1
                    require(
                        all(after[k] - before[k] == sign * n for k, n in zip(("usdc", "btc"), pair)),
                        "Incorrect custody balance delta",
                    )
                    if action == "withdraw":
                        require(after["withdrawNonce"] == index + 1, "Withdrawal counter mismatch")
            elif action in ("grant", "revoke"):
                index = request["nonce"]
                require(
                    after["nonce"] == index + 1
                    and after["epoch"] == index + 1
                    and after["enabled"] == (action == "grant"),
                    "Mandate was not applied",
                )
                require(
                    all(after[k] == before[k] for k in ("usdc", "btc", "dayUsed")),
                    "Authorization moved funds or reset daily risk",
                )
            else:
                index = before["actionNonce"]
                pair = (request["amount"], after["btc"] - before["btc"])
                previous = json.loads(head["pool"])
                require(
                    pair[1] >= request["minOutput"]
                    and pair[0] == before["usdc"] - after["usdc"]
                    and pair[0] == pool["usdc"] - previous["usdc"]
                    and pair[1] == previous["btc"] - pool["btc"]
                    and pool["pool"] == previous["pool"]
                    and pool["round"] == request["round"]
                    and after["actionNonce"] == index + 1
                    and pair[0] == (after["used"] - before["used"]) * USDC
                    and pair[0] == (after["dayUsed"] - before["dayUsed"]) * USDC,
                    "Incorrect shared market fill",
                )
                if expected is not None:
                    require(expected == pair[1], "Fill changed; refresh your quote")
            require(
                (effect["usdc"], effect["btc"]) == pair and effect["index"] == index, "Wrong effect delta"
            )
        else:
            require(request["op"] == "native_swap", "Move rejected operation: " + abort_code(tx, action))
            if self.escrow:
                # A kept abort alone cannot bind the deployment in RVNM v1.
                require(
                    self.conn.execute(
                        "SELECT 1 FROM events WHERE batch IS NULL AND json_extract(payload,'$.ok')=1 LIMIT 1"
                    ).fetchone(),
                    "Move rejected order: " + abort_code(tx, action) + "; no open proof window",
                )
            require(
                not tx.get("effect")
                and all(
                    after[k] == before[k]
                    for k in ("usdc", "btc", "used", "actionNonce", "epoch", "withdrawNonce")
                ),
                "Aborted operation changed user balances",
            )
            prior = json.loads(head["pool"])
            require(
                all(pool[k] == prior[k] for k in ("pool", "usdc", "btc", "round")),
                "Aborted operation changed pool state",
            )
        outcome = dict(
            type=action,
            ok=success,
            code=abort_code(tx, action),
            vmStatus=tx["code"],
            owner=owner,
            txHash=tx["txHash"],
            preRoot=head["head"],
            postRoot=hexword(data["head"]),
            parentVersion=head["version"],
            index=index,
            executedAt=now,
            time=now * 1000,
            automatic=automatic,
            amount=pair[0] if success else request.get("amount", 0),
            output=pair[1],
            before=before,
            after=after,
            gasUsed=tx["gasUsed"],
        )
        if request["op"] == "native_swap":
            outcome.update(
                minOutput=request["minOutput"], round=request["round"], observed=request["observed"]
            )
        if deposit_tx:
            outcome["depositTxHash"] = deposit_tx
        if preview:
            require(success, "Move rejected quote: " + outcome["code"])
            return outcome
        if not maker:
            self.conn.execute("UPDATE owners SET snapshot=? WHERE owner=?", (encoded(after), owner))
            if action in ("grant", "revoke"):
                self.conn.execute(
                    "UPDATE owners SET automatic=0,due=NULL,size=NULL,target=NULL,error=NULL WHERE owner=?",
                    (owner,),
                )
            if (automatic and not success) or (
                success
                and action in ("swap", "withdraw")
                and (
                    self._remaining(after) == 0 or (self._register(owner)["target"] or 2**63) <= after["btc"]
                )
            ):
                self._stop(owner, None if success else outcome["code"])
        if request["op"] == "native_swap" and success:
            pool["price"] = verified_reports(
                {k: request[k] for k in ("prices", "signatures", "round", "observed")},
                self.instance,
                self.config["reporters"],
                json.loads(head["pool"])["round"],
                now,
            )
        elif head["pool"]:
            pool["price"] = json.loads(head["pool"]).get("price", self.opening_price)
        if action == "deposit":
            require(index == head["deposits"] + 1, "Non-contiguous deposit")
        self.conn.execute(
            "UPDATE ledger SET head=?, version=?,pool=?,deposits=?,last_time=? WHERE id=1",
            (
                outcome["postRoot"],
                data["version"],
                encoded(pool),
                index if action == "deposit" else head["deposits"],
                now,
            ),
        )
        if success and (maker or action == "swap"):
            pool_info.sample(self.conn, pool, json.loads(head["pool"]) if head["pool"] else None, outcome, data["version"])
        proof = {"kind": "native", "status": "queued" if self.escrow else "executed"}
        event_id = self.conn.execute(
            "INSERT INTO events(owner,payload,proof,deposit_tx) VALUES(?,?,?,?)",
            (owner, encoded(outcome), encoded(proof), deposit_tx),
        ).lastrowid
        self.conn.executemany(
            "INSERT INTO inputs VALUES(?,?,?)",
            ((event_id, name, content) for name, content in sealed.items()),
        )
        return event_id

    def _deposit(self, owner, index, usdc, btc, now, tx_hash=None):
        require(index == self.ledger()["deposits"] + 1, "Incorrect deposit order")
        if index == 1:
            require(owner == self.maker and (usdc, btc) == SEED, "Unexpected seed")
        else:
            require(self.permitted(owner), "Unexpected deposit owner")
        result = self._execute(
            owner,
            "deposit",
            dict(op="native_deposit", index=index, usdc=usdc, btc=btc),
            now,
            deposit_tx=tx_hash,
        )
        if index == 1:
            # The seed opens the pool at a price compiled into Move. A stale build would
            # leave it far from the reference price, and every quote would be rejected.
            opened = pool_info.spot(json.loads(self.ledger()["pool"]))
            require(
                opened is None or round(float(opened)) == self.opening_price,
                "Rebuild the Native Market packages: the pool opened at another price",
            )
        return result

    def attach(self, escrow):
        with self.write():
            require(
                self.mode == "escrow"
                and all(
                    escrow.info[k] == self.config[k]
                    for k in ("instance", "genesisVersion", "genesisRoot", "maker")
                )
                and sorted(escrow.info["owners"]) == list(self.allow),
                "Escrow deployment differs from the shared genesis",
            )
            pin = digest(escrow.info)
            if "deployment" not in self.config:
                require(self.ledger()["deposits"] == 0, "Existing ledger is missing its deployment pin")
                self.config["deployment"] = pin
                self.conn.execute("UPDATE ledger SET config=?", (encoded(self.config),))
            require(pin == self.config["deployment"], "Escrow identity changed")
            self.escrow = escrow
            if not escrow.state(self.maker)["frozen"]:
                self._sync()

    def _blocked(self):
        """Orders keep running while earlier batches are proved. They stop when too many are waiting, because a batch
        that is not anchored within ten minutes, or not proved within 48 hours after that, can never settle."""
        if not self.escrow:
            return False
        waiting = self.conn.execute("SELECT count(*) FROM batches WHERE status!='settled'").fetchone()[0]
        return self.halted or waiting >= self.waiting_limit

    def _room(self):
        return 16 - self.conn.execute("SELECT count(*) FROM events WHERE batch IS NULL").fetchone()[0]

    def _sync(self):
        if self._blocked():
            return
        available = max(0, self._room() - 2)
        if not available:
            return
        for entry in self.escrow.deposits(self.ledger()["deposits"])[:available]:
            self._deposit(
                entry["owner"].lower(),
                entry["index"],
                entry["usdc"],
                entry["btc"],
                self.escrow.now(),
                entry["txHash"].lower(),
            )

    def _fund(self, owner, body, now):
        if self.escrow:
            tx = body.get("txHash")
            require(
                set(body) == {"txHash"} and isinstance(tx, str) and re.fullmatch("0x[0-9a-fA-F]{64}", tx),
                "Supply a mined NativeStrategy deposit hash",
            )
            self._sync()
            item = self.conn.execute(
                "SELECT id FROM events WHERE owner=? AND deposit_tx=?", (owner, tx.lower())
            ).fetchone()
            require(item is not None, "Deposit not yet confirmed for this owner")
            return item[0]
        require(self.mode == "local" and set(body) == {"usdc", "btc"}, "Only test credits are available here")
        total = self.conn.execute(
            """SELECT COALESCE(SUM(json_extract(payload,'$.amount')),0),
            COALESCE(SUM(json_extract(payload,'$.output')),0) FROM events
            WHERE owner=? AND json_extract(payload,'$.type')='deposit'""",
            (owner,),
        ).fetchone()
        usdc = uint(body.get("usdc"), "tUSDC", 0, 20_000 * USDC - total[0])
        btc = uint(body.get("btc"), "tBTC", 0, 6_000_000 - total[1])
        require(usdc or btc, "Choose a positive test credit")
        return self._deposit(owner, self.ledger()["deposits"] + 1, usdc, btc, now)

    @staticmethod
    def _remaining(s):
        return max(0, min(s["cap"], s["budget"] - s["used"], s["daily"] - s["dayUsed"], s["usdc"] // USDC))

    def _swap(self, state, now, kind, amount):
        report, price = self._reports(now)
        raw = amount * USDC
        return dict(
            op="native_swap",
            amount=raw,
            operation=0 if kind == "transfer" else 1,
            epoch=state["epoch"],
            actionNonce=state["actionNonce"],
            minOutput=0 if kind == "slip" else minimum(raw, price, state["slippageBps"]),
            **report,
        ), price

    def _order(self, owner, s, body, now, preview):
        kind = body.get("type")
        require(kind in ("swap", "transfer", "limit", "slip") and s["nonce"], "Sign a mandate first")
        require(
            uint(body.get("nonce"), "nonce") == s["nonce"]
            and uint(body.get("actionNonce"), "action nonce") == s["actionNonce"],
            "Order uses a stale nonce",
        )
        if kind != "swap":
            require(not preview, "Only swaps can be quoted")
            amount = s["cap"] * 5 if kind == "limit" else s["cap"]
            req, _ = self._swap(s, now, kind, amount)
            return self._execute(owner, kind, req, now)
        head = self.ledger()["head"]
        require(s["enabled"] and now < s["expiresAt"], "Active mandate required")
        require(body.get("head") == head, "Stale quote; refresh the shared market")
        amount = uint(body.get("amount"), "order amount", 1, self._remaining(s))
        req, price = self._swap(s, now, kind, amount)
        if preview:
            trade = self._execute(owner, kind, req, now, preview=True)
            return dict(
                owner=owner,
                agent=s["agent"],
                instance=self.instance,
                head=head,
                nonce=s["nonce"],
                actionNonce=s["actionNonce"],
                amount=amount,
                output=trade["output"],
                minOutput=req["minOutput"],
                budgetLeft=s["budget"] - amount - s["used"],
                price=price,
                round=req["round"],
                gasUsed=trade["gasUsed"],
                expiresAt=min(now + 60, s["expiresAt"]),
            )
        uint(body.get("quoteExpiresAt"), "quote expiry", now + 1, min(now + 60, s["expiresAt"]))
        require(uint(body.get("round"), "quote round") == req["round"], "Price round changed")
        return self._execute(owner, kind, req, now, expected=uint(body.get("expectedOutput"), "output", 1))

    def _stop(self, owner, reason):
        self.conn.execute("UPDATE owners SET automatic=0,due=NULL,error=? WHERE owner=?", (reason, owner))

    def _schedule(self, owner, s, body, now):
        automatic = body.get("automatic")
        require(
            type(automatic) is bool and uint(body.get("nonce"), "nonce") == s["nonce"], "Stale agent update"
        )
        if not automatic:
            self._stop(owner, None)
            return
        require(
            s["enabled"] and now < s["expiresAt"] and self._remaining(s) > 0,
            "No remaining authorized balance",
        )
        cadence = uint(body.get("intervalSeconds"), "interval", 5, 86400)
        size = uint(body.get("orderUSDC", s["cap"]), "scheduled amount", 1, s["cap"])
        target = body.get("targetBtc")
        if target is not None:
            uint(target, "target", s["btc"] + 1)
        self.conn.execute(
            "UPDATE owners SET automatic=1,cadence=?,size=?,target=?,due=?,error=NULL WHERE owner=?",
            (cadence, size, target, now + cadence, owner),
        )

    def _admit(self, owner, *, risk=True):
        if self.escrow:
            require(not self.escrow.state(owner)["frozen"], "Market is frozen; use the L1 recovery path")
            require(
                not self._blocked(),
                "Settlement is behind. Pause the agent now, or use direct wallet recovery.",
            )
            require(self._room() > (2 if risk else 0), "This batch is full; try again in a few seconds")

    def post(self, owner, route, body, key):
        require(self.permitted(owner) and isinstance(body, dict), "Use your own wallet session")
        if route in ("quotes", "mandates/prepare", "withdrawals/prepare"):
            with self.write():
                now = self.escrow.touch() if self.escrow else self.now()
                state = self._snapshot(owner, now)
                if route == "quotes":
                    self._admit(owner)
                    return self._order(owner, state, body, now, True)
                self._admit(owner, risk=route == "mandates/prepare" and body.get("action") == "Grant")
                if route == "withdrawals/prepare":
                    return {"typedData": withdrawal(state, body, now + 300, now)}
                duration = uint(body.get("duration"), "duration", 1, 168)
                return {"typedData": mandate(state, body, now + duration * 3600, now)}
        require(
            isinstance(key, str) and re.fullmatch("[a-zA-Z0-9_-]{8,100}", key), "Idempotency-Key required"
        )
        content = digest([route, body])
        with self.write():
            cached = self.conn.execute(
                "SELECT digest,result FROM requests WHERE owner=? AND id=?", (owner, key)
            ).fetchone()
            if cached:
                require(cached["digest"] == content, "Request ID already used for a different operation")
                index = cached["result"]
            else:
                now = self.escrow.touch() if self.escrow else self.now()
                s = self._snapshot(owner, now)
                if route == "agent":
                    if body.get("automatic"):
                        self._admit(owner)
                    index = self._schedule(owner, s, body, now)
                elif route == "actions":
                    self._admit(owner)
                    index = self._order(owner, s, body, now, False)
                elif route == "deposits":
                    self._admit(owner)
                    index = self._fund(owner, body, now)
                else:
                    require(route in ("mandates", "withdrawals"), "Unknown action")
                    req = signed_request(s, body, now, withdraw=route == "withdrawals")
                    kind = req["op"].removeprefix("native_")
                    self._admit(owner, risk=kind == "grant")
                    index = self._execute(owner, kind, req, now)
                self.conn.execute("INSERT INTO requests VALUES(?,?,?,?)", (owner, key, content, index))
        return {**self.state(owner), "submittedId": index}

    def tick(self):
        with self.lock:
            if self._blocked():
                return
            due = [
                r[0]
                for r in self.conn.execute(
                    "SELECT owner FROM owners WHERE automatic=1 AND due<=? ORDER BY due,slot",
                    (int(self.clock()),),
                )
            ]
        for owner in due:
            try:
                with self.write():
                    row = self._register(owner)
                    now = self.escrow.touch() if self.escrow else self.now()
                    if not row["automatic"] or now < row["due"] or self._blocked():
                        continue
                    if self.escrow and self._room() <= 2:
                        continue  # the worker is about to close this batch; the order goes into the next one
                    s = self._snapshot(owner, now)
                    size = min(row["size"], self._remaining(s))
                    if (
                        not size
                        or not s["enabled"]
                        or now >= s["expiresAt"]
                        or (row["target"] and row["target"] <= s["btc"])
                    ):
                        self._stop(owner, None)
                        continue
                    self._admit(owner)
                    req, _ = self._swap(s, now, "swap", size)
                    self.conn.execute("UPDATE owners SET due=? WHERE owner=?", (now + row["cadence"], owner))
                    self._execute(owner, "swap", req, now, automatic=True)
            except Exception:
                logging.exception("Native schedule paused")
                with self.write():
                    self._stop(
                        owner, "Automatic trading paused; refresh prices and settlement before resuming."
                    )

    def schedule(self, stopping):
        while not stopping.wait(1):
            self.tick()
