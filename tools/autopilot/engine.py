# SPDX-License-Identifier: AGPL-3.0-or-later
"""Single-owner, no-value Move lab. Each request executes on a private copy of the last committed head."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from proof_worker import atomic_json, fsync_dir

ROOT = Path(__file__).resolve().parents[2]
NATIVE = ROOT / "crates/ranvier-aptos-executor/target/debug/examples/autopilot"
ARTIFACTS = ROOT / "target/autopilot-packages"
DOMAIN = (("name", "string"), ("version", "string"), ("chainId", "uint256"), ("salt", "bytes32"))
TERMS = (
    ("owner", "address"),
    ("agent", "bytes32"),
    ("vaultModule", "bytes32"),
    ("action", "string"),
    ("market", "string"),
    ("budgetUSDC", "uint64"),
    ("perTradeUSDC", "uint64"),
    ("slippageBps", "uint64"),
    ("expiresAt", "uint64"),
    ("nonce", "uint64"),
)
META_KEYS = (
    "agent",
    "owner",
    "instance",
    "enabled",
    "budget",
    "cap",
    "used",
    "slippageBps",
    "expiresAt",
    "nonce",
    "actionNonce",
    "usdc",
    "btc",
    "head",
    "epoch",
    "vault",
)
USDC = 1_000_000
START_AMOUNT = 20_000
MAX_TARGET_BTC = 36_000_000
PROFILE = "lab-native-batch-v1"
PROOF_QUEUE_LIMIT = 8


class Invalid(ValueError):
    """An invalid client request; may be returned to the caller."""


def require(condition, message):
    if not condition:
        raise Invalid(message)


def uint(value, name, minimum=0, maximum=2**53 - 1):
    require(type(value) is int and minimum <= value <= maximum, f"Invalid {name}")
    return value


def hexword(value):
    raw = str(value).removeprefix("0x").lower()
    if not re.fullmatch("[a-f0-9]{1,64}", raw):
        raise RuntimeError("Invalid native address or state root")
    return "0x" + raw.zfill(64)


def encoded(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False)


def digest(value):
    return hashlib.sha256(encoded(value).encode()).hexdigest()


def mandate(state, owner, action, budget, cap, slippage, expires, *, at=None):
    require(isinstance(owner, str) and re.fullmatch("0x[0-9a-fA-F]{40}", owner), "Invalid owner")
    require(
        not state["owner"] or state["owner"] == owner.lower(), "Local vault belongs to a different wallet"
    )
    require(action in ("Grant", "Revoke"), "Invalid mandate type")
    require(action != "Revoke" or state["enabled"], "Nothing to revoke")
    budget = uint(budget, "budget", 1, START_AMOUNT)
    cap = uint(cap, "per-trade cap", 1, budget)
    if action == "Grant" and state["owner"]:
        require(budget * USDC <= state["usdc"], "Budget exceeds the available tUSDC balance")
    uint(slippage, "slippage", 0, 500)
    now = int(time.time()) if at is None else at
    uint(expires, "expiry", now + 1, now + 168 * 3600)
    return {
        "domain": {"name": "Ranvier Autopilot", "version": "1", "chainId": 1, "salt": state["instance"]},
        "primaryType": "Mandate",
        "types": {
            name: [{"name": k, "type": v} for k, v in fields]
            for name, fields in (("EIP712Domain", DOMAIN), ("Mandate", TERMS))
        },
        "message": {
            "owner": owner.lower(),
            "agent": state["agent"],
            "vaultModule": hexword("5a17"),
            "action": action,
            "market": "FlowX tUSDC/tBTC 0.05%",
            "budgetUSDC": budget,
            "perTradeUSDC": cap,
            "slippageBps": slippage,
            "expiresAt": expires,
            "nonce": state["nonce"],
        },
    }


def parse_signed(state, body):
    typed = body.get("typedData")
    require(isinstance(typed, dict) and isinstance(typed.get("message"), dict), "Missing typed message")
    msg = typed["message"]
    canonical = mandate(
        state,
        *(
            msg.get(key)
            for key in ("owner", "action", "budgetUSDC", "perTradeUSDC", "slippageBps", "expiresAt")
        ),
    )
    require(encoded(typed) == encoded(canonical), "Stale or altered wallet request")
    signature = body.get("signature")
    require(
        isinstance(signature, str) and re.fullmatch("0x[0-9a-fA-F]{130}", signature),
        "Expected a 65-byte wallet signature",
    )
    # Move performs the authoritative secp256k1 recovery and consumes the permit.
    return {
        "op": msg["action"].lower(),
        "owner": msg["owner"],
        "budget": msg["budgetUSDC"],
        "cap": msg["perTradeUSDC"],
        "slippageBps": msg["slippageBps"],
        "expiresAt": msg["expiresAt"],
        "nonce": msg["nonce"],
        "signature": signature.lower(),
    }


def outcome(tx):
    if tx["ok"]:
        return "OK"
    location = tx.get("abortModule") or ""
    if "vault" not in location:
        return "E_POOL_PRICE" if "pool" in location and tx["code"] == "move_abort:8" else tx["code"]
    errors = {
        5: "E_AGENT",
        6: "E_CAPABILITY_REVOKED",
        7: "E_MANDATE_EXPIRED",
        9: "E_TRADE_CAP",
        10: "E_BUDGET_EXHAUSTED",
        11: "E_SLIPPAGE",
        12: "E_DEADLINE",
        18: "E_EPOCH",
        19: "E_ACTION_NONCE",
        20: "E_OUTBOUND_TRANSFER",
        21: "E_RECIPIENT",
    }
    return next((name for n, name in errors.items() if tx["code"] == f"move_abort:{n}"), tx["code"])


def action(state, body, *, preview=False, scheduled_order=None):
    require(state["owner"], "Sign a mandate first")
    kind = body.get("type")
    require(kind in ("swap", "limit", "transfer", "slip"), "Unknown action")
    require(
        uint(body.get("nonce"), "nonce") == state["nonce"]
        and uint(body.get("actionNonce"), "action nonce") == state["actionNonce"],
        "State changed. Refresh before submitting another trade.",
    )
    amount = min(state["cap"], state["budget"] - state["used"], state["usdc"] // USDC)
    if scheduled_order is not None:
        require(
            kind == "swap" and type(scheduled_order) is int and 1 <= scheduled_order <= state["cap"],
            "Invalid scheduled swap size",
        )
        amount = min(scheduled_order, amount)
    if preview or any(field in body for field in ("amount", "head", "quoteExpiresAt", "expectedOutput")):
        require(kind == "swap" and body.get("head") == state["head"], "Quote is stale. Refresh it.")
        require(state["enabled"] and state["expiresAt"] > time.time(), "Active mandate required")
        amount = uint(body.get("amount"), "swap amount", 1, amount)
        if not preview:
            deadline = uint(body.get("quoteExpiresAt"), "quote expiry", 1, state["expiresAt"])
            require(time.time() < deadline <= int(time.time()) + 60, "Quote expired. Refresh it.")
            uint(body.get("expectedOutput"), "expected output", 1)
    return {
        "op": kind,
        "owner": state["owner"],
        "nonce": state["nonce"],
        "epoch": state["epoch"],
        "actionNonce": state["actionNonce"],
        "amount": state["cap"] * 5 if kind == "limit" else (amount or state["cap"]),
        "slippageBps": state["slippageBps"],
        "expiresAt": state["expiresAt"],
    }


class Engine:
    """SQLite is the commit point for the new VM head, receipt and durable outbox."""

    def __init__(self, data, binary=NATIVE, packages=ARTIFACTS, *, reserve=None):
        self.reserve = reserve
        self.proof_queue_limit = None
        self.data = Path(data).resolve()
        self.binary, self.packages = Path(binary).resolve(), Path(packages).resolve()
        self.data.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(self.data / "autopilot.sqlite", check_same_thread=False, timeout=120)
        self.conn.executescript("""
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS vault(
                singleton INTEGER PRIMARY KEY CHECK(singleton=1), state TEXT NOT NULL,
                automatic INTEGER NOT NULL DEFAULT 0, interval_seconds INTEGER NOT NULL DEFAULT 60,
                next_run INTEGER NOT NULL DEFAULT 0, last_error TEXT,
                order_usdc INTEGER, target_btc INTEGER);
            CREATE TABLE IF NOT EXISTS files(name TEXT PRIMARY KEY, content BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS requests(
                request_id TEXT PRIMARY KEY, digest TEXT NOT NULL, response TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY, job_id TEXT UNIQUE NOT NULL, payload TEXT NOT NULL,
                proof_job TEXT, sent INTEGER NOT NULL DEFAULT 0);
        """)
        with self.lock, self.conn:
            self.conn.execute("BEGIN IMMEDIATE")
            # Add scheduler-only preferences without rewriting an existing
            # committed head or proof/event payload.
            columns = {row[1] for row in self.conn.execute("PRAGMA table_info(vault)")}
            if "order_usdc" not in columns:
                self.conn.execute("ALTER TABLE vault ADD COLUMN order_usdc INTEGER")
            if "target_btc" not in columns:
                self.conn.execute("ALTER TABLE vault ADD COLUMN target_btc INTEGER")
            self.conn.execute(
                "CREATE TABLE IF NOT EXISTS runtime_mode (id INTEGER PRIMARY KEY CHECK(id=1), reserved INTEGER NOT NULL)"
            )
            mode = self.conn.execute("SELECT reserved FROM runtime_mode").fetchone()
            fresh = not self.conn.execute("SELECT 1 FROM vault").fetchone()
            if not mode:
                require(fresh or reserve is None, "A reserve must start on a fresh ledger")
                self.conn.execute("INSERT INTO runtime_mode VALUES(1,?)", (int(reserve is not None),))
            else:
                require(
                    bool(mode[0]) == (reserve is not None), "Restart the ledger in its original reserve mode"
                )
            if fresh:
                instance = "0x" + secrets.token_hex(32)
                init = self._native({"op": "init", "instance": instance})
                state = dict(
                    instance=instance,
                    agent=hexword(init["agent"]),
                    owner=None,
                    usdc=0,
                    btc=0,
                    enabled=False,
                    expiresAt=0,
                    used=0,
                    budget=1000,
                    cap=100,
                    slippageBps=50,
                    epoch=0,
                    nonce=0,
                    actionNonce=0,
                    head=hexword(init["head"]),
                )
                self.conn.execute("INSERT INTO vault(singleton,state) VALUES(1,?)", (encoded(state),))
        self.flush()

    def _native(self, request, *, preview=False, quote=None):
        with tempfile.TemporaryDirectory(dir=self.data, prefix=".working-") as tmp:
            scratch = Path(tmp)
            for name, blob in self.conn.execute("SELECT name,content FROM files"):
                (scratch / name).write_bytes(blob)
            proc = subprocess.run(
                [self.binary, scratch, self.packages],
                text=True,
                input=encoded(request),
                capture_output=True,
                timeout=120,
            )
            if proc.returncode:
                raise RuntimeError("Native executor failed: " + proc.stderr[-500:])
            result = json.loads(proc.stdout)
            if "error" in result:
                raise RuntimeError("Native executor: " + result["error"])
            if preview:
                return result
            receipt = result.get("receipt", {})
            if quote:
                require(
                    receipt["ok"] and receipt["output"] == quote["expectedOutput"],
                    "The fill changed. Refresh your quote.",
                )
                require(receipt["executedAt"] < quote["quoteExpiresAt"], "Quote expired. Refresh it.")
            if request["op"] in ("grant", "revoke"):
                require(receipt.get("ok"), "Move rejected the wallet authorization")
            if request["op"] != "init":
                job_id = request["id"]
                source = scratch / "receipts" / job_id
                evidence = self.data / "evidence" / job_id
                evidence.parent.mkdir(mode=0o700, exist_ok=True)
                if not source.is_dir() or receipt.get("id") != job_id:
                    raise RuntimeError("Missing signed execution evidence")
                if request["op"] == "grant" and request["nonce"] == 0:
                    # These two fixed lab mints follow the first grant in the same
                    # VM commit. Keep the signed calls, not two duplicate snapshots.
                    for asset, name in (("usdc", "seedReceipt"), ("btc", "seedBtcReceipt")):
                        seed = receipt[name]
                        digest = hexword(seed["txHash"])[2:]
                        signed = (scratch / "receipts" / digest / "signed-transaction.bcs").read_bytes()
                        require(hashlib.sha256(signed).hexdigest() == digest, "Test funding receipt mismatch")
                        (source / f"seed-{asset}.bcs").write_bytes(signed)
                for entry in source.iterdir():
                    with entry.open("rb") as f:
                        os.fsync(f.fileno())
                fsync_dir(source)
                source.rename(evidence)
                fsync_dir(evidence.parent)
            for f in scratch.iterdir():
                if f.is_file() and not f.is_symlink():
                    self.conn.execute("INSERT OR REPLACE INTO files VALUES(?,?)", (f.name, f.read_bytes()))
            return result

    def _head(self):
        return json.loads(self.conn.execute("SELECT state FROM vault").fetchone()[0])

    def _proof_queue(self):
        """Return the durable proof backlog for this one-owner vault.

        The event/outbox row is the authority.  A missing job file can mean a
        crash between the SQLite commit and outbox publication, so it consumes
        capacity.  Likewise malformed or partially-written worker documents
        remain outstanding rather than being silently discarded.
        """
        limit = self.proof_queue_limit
        if limit is None:
            return {"limit": None, "unfinished": 0, "saturated": False}
        require(type(limit) is int and limit > 0, "Invalid proof queue limit")
        unfinished = 0
        for job_id, payload in self.conn.execute(
            "SELECT job_id,payload FROM events WHERE proof_job IS NOT NULL ORDER BY id"
        ):
            event = json.loads(payload)
            # In fleet execution mode policy.py materializes a distinct
            # execution-jobs document while retaining jobs/<id>.json.  Once it
            # exists, it is authoritative; do not mistake a policy proof for a
            # proved execution receipt.
            execution = self.data / "execution-jobs" / (job_id + ".json")
            policy = self.data / "jobs" / (job_id + ".json")
            path, kind = (execution, "execution") if execution.exists() else (policy, "policy")
            try:
                job = json.loads(path.read_text())
                complete = (
                    job["id"] == job_id
                    and job["kind"] == kind
                    and job["event"] == event
                    and job["status"] == "proven"
                    and isinstance(job.get("publicValues"), str)
                    and isinstance(job.get("programKey"), str)
                    and isinstance(job.get("proofBytes"), str)
                )
            except (OSError, KeyError, TypeError, ValueError):
                complete = False
            unfinished += not complete
        return {"limit": limit, "unfinished": unfinished, "saturated": unfinished >= limit}

    def _require_proof_capacity(self):
        backlog = self._proof_queue()
        require(
            not backlog["saturated"],
            f"Proof queue is full ({backlog['limit']} unfinished swaps). Wait for a proof to finish or settle.",
        )
        return backlog

    def _pause_for_proof_backpressure(self):
        self.conn.execute(
            "UPDATE vault SET automatic=0,next_run=0,last_error=?",
            (f"Automatic trades paused: proof queue has {self.proof_queue_limit} unfinished swaps.",),
        )

    def flush(self):
        # Publishing a job twice after a crash must never undo worker progress.
        with self.lock, self.conn:
            self.conn.execute("BEGIN IMMEDIATE")
            for job_id, document in self.conn.execute(
                "SELECT job_id,proof_job FROM events WHERE proof_job IS NOT NULL AND sent=0"
            ):
                path = self.data / "jobs" / (job_id + ".json")
                if not path.exists():
                    atomic_json(path, json.loads(document))
                self.conn.execute("UPDATE events SET sent=1 WHERE job_id=?", (job_id,))

    def _proof_progress(self, tag, kind):
        """Expose bounded, public lifecycle data, never process paths or raw logs."""
        attempts = self.data / "attempts" / tag
        current = max(attempts.glob(kind + "-*"), default=None)
        if current is None:
            return {}
        try:
            telemetry = current / "telemetry.jsonl"
            with telemetry.open("rb") as stream:
                stream.seek(max(0, telemetry.stat().st_size - 1024))
                rows = stream.read().splitlines()
            last = json.loads(rows[-1])
            return {
                "elapsedSeconds": int(last["elapsed_seconds"]),
                "lastUpdate": int(telemetry.stat().st_mtime),
            }
        except (OSError, IndexError, KeyError, ValueError):
            return {}

    def _attach_private_status(self, proof, inclusion, job_id, event):
        if proof["status"] != "proven":
            return
        kind = proof["kind"]
        digest = hashlib.sha256(bytes.fromhex(proof["publicValues"][2:])).hexdigest()
        identity = {"kind": kind, "transaction": event["txHash"], "statementSha256": digest}
        record = proof.get("privateReceipt")
        market = proof.get("privateSettlement")
        if not market:
            try:
                delivery = json.loads(inclusion.with_name(job_id + ".delivery.json").read_text())
            except FileNotFoundError:
                return
            require(
                all(delivery.get(k) == v for k, v in identity.items())
                and delivery.get("status") in ("pending-private", "needs-review")
                and delivery.get("stage") in ("registration", "settlement"),
                "Wrong private delivery status",
            )
            proof["privateDelivery"] = {k: delivery[k] for k in ("status", "stage")}
            return
        final = self.data / "native-market" / kind / (job_id + ".finalized.json")
        if final.is_file():
            value = json.loads(final.read_text())
            expected = {
                **identity,
                "status": "finalized-private",
                "registryTxHash": record["txHash"],
                "marketTxHash": market["txHash"],
            }
            require(
                all(value.get(k) == v for k, v in expected.items())
                and all(
                    re.fullmatch(r"0x[0-9a-f]{64}", str(value.get(k)))
                    for k in ("checkpoint", "registryBlockHash", "marketBlockHash")
                )
                and record["block"] < market["block"] <= uint(value.get("number"), "checkpoint height", 1),
                "Private checkpoint does not cover these receipts",
            )
            proof["privateFinality"] = {
                **expected,
                **{k: value[k] for k in ("checkpoint", "number", "registryBlockHash", "marketBlockHash")},
            }
            if "marketProof" in value:
                verified = value["marketProof"]
                require(
                    isinstance(verified, dict)
                    and all(
                        re.fullmatch(r"0x[0-9a-f]{64}", str(verified.get(k)))
                        for k in ("registryStateRoot", "marketStateRoot")
                    )
                    and isinstance(verified.get("codeSha256"), dict)
                    and set(verified["codeSha256"]) == {"registry", "market", "verifier"}
                    and all(re.fullmatch(r"[0-9a-f]{64}", str(h)) for h in verified["codeSha256"].values())
                    and verified.get("balances") == {k: market["balances"][k] for k in ("usdc", "btc")}
                    and verified.get("makerBalances") == market["makerBalances"],
                    "Private market proof does not match settlement",
                )
                proof["privateFinality"]["marketProof"] = {
                    k: verified[k]
                    for k in (
                        "registryStateRoot",
                        "marketStateRoot",
                        "codeSha256",
                        "balances",
                        "makerBalances",
                    )
                }
                if value.get("browserEvidence") is not None:
                    pin = value["browserEvidence"]
                    require(
                        isinstance(pin, str) and re.fullmatch("[a-f0-9]{64}", pin),
                        "Invalid proof bundle digest",
                    )
                    proof["privateFinality"]["browserEvidence"] = pin

    def _event(self, item):
        row_id, job_id, payload = item
        result = {"id": row_id, **json.loads(payload)}
        proofs = {}
        if result["ok"] and result["type"] == "swap":
            for kind, queue in (("policy", "jobs"), ("execution", "execution-jobs")):
                path = self.data / queue / (job_id + ".json")
                if not path.is_file():
                    continue
                job = json.loads(path.read_text())
                require(
                    job["id"] == job_id and job["kind"] == kind and job["event"] == json.loads(payload),
                    "Receipt identity mismatch",
                )
                proof = {"kind": kind, "status": job["status"]}
                if job["status"] == "proving":
                    proof.update(self._proof_progress(job_id, kind))
                if job.get("error"):
                    proof["error"] = job["error"][:200]
                for key in ("evidenceDigest", "publicValues", "programKey", "proofBytes", "settlement"):
                    if key in job:
                        proof[key] = job[key]
                inclusion = self.data / "native-records" / kind / (job_id + ".included.json")
                if inclusion.is_file() and proof["status"] == "proven":
                    record = json.loads(inclusion.read_text())
                    require(
                        record["kind"] == kind
                        and record["chainId"] == 42
                        and record["runtime"] == 498
                        and record["transaction"] == result["txHash"]
                        and record["programKey"] == proof["programKey"]
                        and record["status"] == "included-private"
                        and record["statementSha256"]
                        == hashlib.sha256(bytes.fromhex(proof["publicValues"][2:])).hexdigest(),
                        "Private receipt mismatch",
                    )
                    proof["privateReceipt"] = record
                    settled = self.data / "native-market" / kind / (job_id + ".settled.json")
                    if settled.exists():
                        market = json.loads(settled.read_text())
                        require(
                            market["kind"] == kind
                            and market["status"] == "settled-private"
                            and market["registry"] == record["registry"]
                            and market["chainId"] == 42
                            and market["transaction"] == record["transaction"]
                            and market["statementSha256"] == record["statementSha256"]
                            and market["runtime"] == 498
                            and record["block"] < market["block"]
                            and market["makerBalances"]["usdc"] + market["balances"]["usdc"] == 20_000_000_000
                            and market["makerBalances"]["btc"] + market["balances"]["btc"] == 36_000_000
                            and all(
                                market["balances"][k] == result["after"][k]
                                for k in ("usdc", "btc", "used", "epoch", "actionNonce")
                            ),
                            "Private ledger does not match this trade",
                        )
                        proof["privateSettlement"] = market
                self._attach_private_status(proof, inclusion, job_id, result)
                proofs[kind] = proof
            manifest = self.data / "evidence" / job_id / "proof-input.json"
            if manifest.is_file():
                result["artifacts"] = {
                    name: digest
                    for name, digest in json.loads(manifest.read_text())["artifacts"].items()
                    if name
                    in ("parent.bcs", "batch.bcs", "output.bcs", "signed-transaction.bcs", "receipt.json")
                }
            if self.reserve:
                proofs.setdefault("execution", {"status": "queued", "kind": "execution"})
                if proofs.get("policy", {}).get("status") == "queued":
                    proofs.pop("policy")
            if not proofs:
                proofs["policy"] = {"status": "queued", "kind": "policy"}
        result["proofs"] = proofs
        result["proof"] = proofs.get("execution") or proofs.get("policy") or {"status": "not-requested"}
        result["settlement"] = result["proof"].get("settlement", {"status": "not-submitted"})
        return result

    def state(self):
        with self.lock:
            active, interval, due, error, order, target = self.conn.execute(
                "SELECT automatic,interval_seconds,next_run,last_error,order_usdc,target_btc FROM vault"
            ).fetchone()
            events = [
                self._event(row)
                for row in self.conn.execute(
                    "SELECT id,job_id,payload FROM events ORDER BY id DESC LIMIT 100"
                )
            ]
            head = self._head()
            return {
                **head,
                "reserve": self.reserve.state(head) if self.reserve else None,
                "automatic": bool(active),
                "intervalSeconds": interval,
                "nextRun": due or None,
                "agentError": error,
                "orderUSDC": order if order is not None else head["cap"],
                "targetBtc": target,
                "profile": PROFILE,
                **({"proofQueue": self._proof_queue()} if self.proof_queue_limit else {}),
                "events": events,
            }

    def receipt(self, index):
        with self.lock:
            item = self.conn.execute("SELECT id,job_id,payload FROM events WHERE id=?", (index,)).fetchone()
            require(item is not None, "Receipt not found")
            return self._event(item)

    def chain_evidence(self, index):
        """Serve one verified witness bundle, never the containing operator workspace."""
        with self.lock:
            item = self.conn.execute("SELECT id,job_id,payload FROM events WHERE id=?", (index,)).fetchone()
            require(item is not None and re.fullmatch("[a-f0-9]{64}", item[1]), "Receipt not found")
            event = self._event(item)
            proof = event["proof"]
            final = proof.get("privateFinality")
            require(final and final.get("browserEvidence"), "No browser evidence for this receipt")
            path = self.data / "native-market" / proof["kind"] / (item[1] + ".browser.json")
            require(
                path.is_file() and not path.is_symlink() and path.stat().st_size <= 3 * 1024 * 1024,
                "Invalid browser evidence file",
            )
            body = path.read_bytes()
            require(hashlib.sha256(body).hexdigest() == final["browserEvidence"], "Browser evidence changed")
            bundle = json.loads(body)
            require(
                bundle["version"] == 1
                and bundle["kind"] == proof["kind"]
                and bundle["checkpoint"] == final["checkpoint"]
                and bundle["transaction"] == event["txHash"],
                "Unrelated browser evidence",
            )
            return bundle

    def prepare(self, body):
        with self.lock:
            duration = uint(body.get("duration"), "duration", 1, 168)
            return {
                "typedData": mandate(
                    self._head(),
                    body.get("owner"),
                    body.get("action"),
                    body.get("budget"),
                    body.get("cap"),
                    body.get("slippageBps"),
                    int(time.time()) + duration * 3600,
                )
            }

    def quote(self, body):
        """Run a real signed CLMM swap against a private copy. Never publish its outputs."""
        with self.lock:
            self._require_proof_capacity()
            head = self._head()
            if self.reserve:
                self.reserve.require_active(head)
            req = action(head, body, preview=True)
            raw = self._native({**req, "id": secrets.token_hex(32)}, preview=True)
            tx = raw["receipt"]
            require(tx["ok"], "Move rejected this order: " + outcome(tx))
            amount = req["amount"]
            minimum = (amount * USDC * (10_000 - head["slippageBps"]) + 7_999_999) // 8_000_000
            output = raw["btc"] - head["btc"]
            require(
                output >= minimum
                and output == tx["output"]
                and head["usdc"] - raw["usdc"] == amount * USDC
                and raw["actionNonce"] == head["actionNonce"] + 1
                and raw["used"] == head["used"] + amount
                and hexword(raw["agent"]) == head["agent"]
                and hexword(raw["instance"]) == head["instance"],
                "Unexpected preview result",
            )
            return {
                **{k: head[k] for k in ("owner", "instance", "agent", "head", "nonce", "actionNonce")},
                "amount": amount,
                "output": output,
                "minOutput": minimum,
                "gasUsed": tx["gasUsed"],
                "budgetLeft": head["budget"] - raw["used"],
                "expiresAt": min(head["expiresAt"], int(time.time()) + 60),
            }

    def _execute(self, previous, req, automatic, quote=None):
        if self.reserve and req["op"] not in ("revoke", "grant"):
            self.reserve.require_active(previous)
        job_id = secrets.token_hex(32)
        raw = self._native({**req, "id": job_id}, quote=quote)
        tx = raw["receipt"]
        if hexword(raw["instance"]) != previous["instance"] or hexword(raw["agent"]) != previous["agent"]:
            raise RuntimeError("Native runtime identity changed")
        state = {k: raw[k] for k in META_KEYS if k in raw}
        state.update(
            agent=hexword(raw["agent"]), owner=req["owner"], head=hexword(raw["head"]), epoch=raw["epoch"]
        )
        op = req["op"]
        if not tx["ok"] and any(state[k] != previous[k] for k in ("usdc", "btc", "used", "actionNonce")):
            raise RuntimeError("Inconsistent vault rollback")
        if op in ("grant", "revoke") and state["nonce"] != previous["nonce"] + 1:
            raise RuntimeError("Mandate nonce did not advance")
        event = {
            "type": op,
            "time": int(time.time() * 1000),
            "ok": tx["ok"],
            "code": outcome(tx),
            "vmStatus": tx["code"],
            "abortModule": tx.get("abortModule"),
            "amount": req.get("amount", 0) * USDC,
            "output": state["btc"] - previous["btc"] if op == "swap" else 0,
            "before": previous,
            "after": state,
            "executedAt": raw["trustedTime"],
            "automatic": automatic,
            "gasUsed": tx["gasUsed"],
            **{k: hexword(tx[k]) for k in ("txHash", "preRoot", "postRoot")},
        }
        job = None
        if event["ok"] and op == "swap":
            job = encoded(
                {
                    "id": job_id,
                    "status": "queued",
                    "kind": "policy",
                    "artifacts": str(self.data / "evidence" / job_id),
                    "event": event,
                    **{k: event[k] for k in ("txHash", "preRoot", "postRoot")},
                }
            )
        inserted = self.conn.execute(
            "INSERT INTO events(job_id,payload,proof_job) VALUES(?,?,?)", (job_id, encoded(event), job)
        )
        self.conn.execute("UPDATE vault SET state=?", (encoded(state),))
        if op in ("grant", "revoke"):
            self.conn.execute(
                "UPDATE vault SET automatic=0,next_run=0,last_error=NULL,order_usdc=NULL,target_btc=NULL"
            )
        elif state["used"] >= state["budget"] or (automatic and not tx["ok"]):
            self.conn.execute(
                "UPDATE vault SET automatic=0,next_run=0,last_error=?",
                (tx["code"] if automatic and not tx["ok"] else None,),
            )
        elif tx["ok"]:
            # A manual fill can also complete a recurring strategy.
            self.conn.execute(
                "UPDATE vault SET automatic=0,next_run=0,last_error=NULL WHERE automatic=1 AND target_btc<=?",
                (state["btc"],),
            )
        return inserted.lastrowid

    def post(self, route, body, key):
        require(isinstance(body, dict), "Expected a JSON object")
        if route == "mandates/prepare":
            return self.prepare(body)
        if route == "quotes":
            return self.quote(body)
        require(
            isinstance(key, str) and re.fullmatch(r"[a-zA-Z0-9_-]{8,100}", key),
            "Provide a unique Idempotency-Key",
        )
        content = digest([route, body])
        with self.lock:
            with self.conn:
                self.conn.execute("BEGIN IMMEDIATE")
                cached = self.conn.execute(
                    "SELECT digest,response FROM requests WHERE request_id=?", (key,)
                ).fetchone()
                if cached:
                    require(cached[0] == content, "Idempotency key already used for a different request")
                    return {**self.state(), "submittedId": json.loads(cached[1])}
                previous = self._head()
                if route == "agent":
                    require(uint(body.get("nonce"), "nonce") == previous["nonce"], "Stale mandate")
                    start = body.get("automatic")
                    require(type(start) is bool, "Invalid scheduler setting")
                    delay = uint(body.get("intervalSeconds"), "cadence", 5, 86400)
                    order = uint(
                        body.get("orderUSDC", previous["cap"]), "scheduled swap size", 1, previous["cap"]
                    )
                    target = body.get("targetBtc")
                    require(
                        target is None
                        or (type(target) is int and previous["btc"] < target <= MAX_TARGET_BTC),
                        "Target BTC must be above the current balance",
                    )
                    if start:
                        if self.reserve:
                            self.reserve.require_active(previous)
                        require(self._can_run(previous), "No active mandate with available budget")
                        self._require_proof_capacity()
                    self.conn.execute(
                        "UPDATE vault SET automatic=?, interval_seconds=?, next_run=?, last_error=NULL,order_usdc=?,target_btc=?",
                        (start, delay, int(time.time()) + delay if start else 0, order, target),
                    )
                    index = None
                else:
                    require(route in ("mandates", "actions"), "Unknown operation")
                    if route == "actions" and body.get("type") == "swap":
                        self._require_proof_capacity()
                    req = parse_signed(previous, body) if route == "mandates" else action(previous, body)
                    if self.reserve and req["op"] == "grant" and previous["owner"]:
                        status = self.reserve.state(previous)
                        require(not status["frozen"], "Cannot renew a closed reserve")
                        require(not status["pending"], "Wait for settlement before replacing this mandate")
                    quote = body if route == "actions" and "expectedOutput" in body else None
                    index = self._execute(previous, req, False, quote=quote)
                self.conn.execute("INSERT INTO requests VALUES(?,?,?)", (key, content, encoded(index)))
            self.flush()
            if self.reserve and route == "mandates":
                self.reserve.state(self._head(), provision=True)
            return {**self.state(), "submittedId": index}

    @staticmethod
    def _can_run(state):
        return (
            state["enabled"]
            and state["used"] < state["budget"]
            and state["usdc"] >= USDC
            and state["expiresAt"] > time.time()
        )

    def tick(self):
        """Take at most one action, without trying to catch up for offline time."""
        with self.lock:
            with self.conn:
                self.conn.execute("BEGIN IMMEDIATE")
                on, due, interval, order, target = self.conn.execute(
                    "SELECT automatic,next_run,interval_seconds,order_usdc,target_btc FROM vault"
                ).fetchone()
                if not on or time.time() < due:
                    return
                state = self._head()
                if target is not None and state["btc"] >= target:
                    self.conn.execute("UPDATE vault SET automatic=0,next_run=0,last_error=NULL")
                    return
                if not self._can_run(state):
                    self.conn.execute("UPDATE vault SET automatic=0,next_run=0")
                    return
                if self._proof_queue()["saturated"]:
                    self._pause_for_proof_backpressure()
                    return
                if self.reserve:
                    reserve = self.reserve.state(state)
                    if reserve["stage"] != "active":
                        self.conn.execute("UPDATE vault SET automatic=0,next_run=0")
                        return
                    if reserve["pending"]:
                        self.conn.execute("UPDATE vault SET next_run=?", (int(time.time()) + interval,))
                        return
                self.conn.execute("UPDATE vault SET next_run=?", (int(time.time()) + interval,))
                self._execute(
                    state,
                    action(
                        state,
                        {"type": "swap", "nonce": state["nonce"], "actionNonce": state["actionNonce"]},
                        scheduled_order=order if order is not None else state["cap"],
                    ),
                    True,
                )
            self.flush()

    def pause_on_failure(self):
        with self.lock, self.conn:
            self.conn.execute(
                "UPDATE vault SET automatic=0,next_run=0,last_error='Execution paused; check the runtime log.'"
            )
