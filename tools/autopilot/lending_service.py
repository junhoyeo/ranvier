#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Private, signed bridge to the local supply-only Native Lending VM.

The HTTP layer authenticates the Ethereum owner before calling this module.  It
never accepts an owner, Move key, recipient, or VM path from a browser.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_typed_data

from engine import Invalid, encoded, require
from sessions import owner_address

PROFILE = "ranvier-native-lending-v1"
DOMAIN = (
    ("name", "string"),
    ("version", "string"),
    ("chainId", "uint256"),
    ("salt", "bytes32"),
)
TERMS = (
    ("owner", "address"),
    ("origin", "string"),
    ("instance", "bytes32"),
    ("moveOwner", "bytes32"),
    ("agent", "bytes32"),
    ("vault", "bytes32"),
    ("asset", "bytes32"),
    ("operation", "string"),
    ("amount", "uint64"),
    ("feeBuffer", "uint64"),
    ("feeLimit", "uint64"),
    ("cap", "uint64"),
    ("vaultExpiresAt", "uint64"),
    ("expiresAt", "uint64"),
    ("nonce", "uint64"),
    ("version", "uint64"),
    ("head", "bytes32"),
)
OPS = frozenset(
    ("create", "fund", "supply", "withdraw", "revoke", "emergency", "redeem")
)
ACTION_OPS = frozenset(("supply", "withdraw", "emergency"))
ADDRESS32 = re.compile(r"0x[0-9a-f]{64}")


def _uint(value, name, minimum=0, maximum=2**64 - 1):
    # Public JSON uses strings so JavaScript cannot lose precision.
    if isinstance(value, str) and re.fullmatch(r"(?:0|[1-9][0-9]*)", value):
        value = int(value)
    require(type(value) is int and minimum <= value <= maximum, f"Invalid {name}")
    return value


def _word(value, name):
    require(
        isinstance(value, str) and ADDRESS32.fullmatch(value.lower()), f"Invalid {name}"
    )
    return value.lower()


class LendingService:
    """Durable isolated-lending coordinator; SQLite is the commit point."""

    def __init__(
        self, data: Path, binary: Path, packages: Path, origin: str, *, clock=time.time
    ):
        require(isinstance(origin, str) and origin, "Invalid origin")
        self.data = Path(data).resolve()
        self.data.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.binary, self.packages, self.origin = (
            Path(binary).resolve(),
            Path(packages).resolve(),
            origin,
        )
        self.clock, self.lock = clock, threading.RLock()
        self.snapshots = self.data / "vaults"
        self.snapshots.mkdir(mode=0o700, exist_ok=True)
        self.conn = sqlite3.connect(
            self.data / "lending.sqlite", check_same_thread=False, timeout=60
        )
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript("""
            PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS deployment(id INTEGER PRIMARY KEY CHECK(id=1), instance TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS owners(owner TEXT PRIMARY KEY, instance TEXT NOT NULL, nonce INTEGER NOT NULL DEFAULT 0,
                version INTEGER NOT NULL DEFAULT 0, head TEXT NOT NULL DEFAULT '0x0000000000000000000000000000000000000000000000000000000000000000', snapshot TEXT, state TEXT);
            CREATE TABLE IF NOT EXISTS requests(owner TEXT NOT NULL, key TEXT NOT NULL, digest TEXT NOT NULL, response TEXT NOT NULL,
                PRIMARY KEY(owner,key));
            CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, owner TEXT NOT NULL, payload TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS lending_events_owner ON events(owner,id);
        """)
        columns = {item[1] for item in self.conn.execute("PRAGMA table_info(owners)")}
        if "snapshot" not in columns:
            self.conn.execute("ALTER TABLE owners ADD COLUMN snapshot TEXT")
        deployment = self.conn.execute(
            "SELECT instance FROM deployment WHERE id=1"
        ).fetchone()
        if deployment is None:
            # This is a private deployment identity, generated once per data
            # directory. It is never re-derived from a wallet address, so a
            # fresh same-origin deployment cannot replay an old signature.
            instance = "0x" + os.urandom(32).hex()
            self.conn.execute(
                "INSERT INTO deployment(id,instance) VALUES(1,?)", (instance,)
            )
        self.instance = self.conn.execute(
            "SELECT instance FROM deployment WHERE id=1"
        ).fetchone()["instance"]
        self.conn.commit()
        self.genesis = self.data / "genesis"

    def prewarm(self):
        """Publish Aave once before announcing the market. Never clone an owner's keys."""
        with self.lock, tempfile.TemporaryDirectory(dir=self.data) as tmp:
            root = Path(tmp) / "genesis"
            if self.genesis.exists():
                root = self.genesis
            else:
                result = self._run(root, {"op": "genesis"})
                require(result == {"initialized": True}, "Lending genesis failed")
            require(
                not root.is_symlink()
                and {f.name for f in root.iterdir()} == {"ledger.bcs", "meta.json"}
                and all(f.is_file() and not f.is_symlink() for f in root.iterdir()),
                "Invalid lending genesis",
            )
            if root != self.genesis:
                os.replace(root, self.genesis)

    def close(self):
        self.conn.close()

    def _now(self):
        value = self.clock()
        require(isinstance(value, (int, float)) and value >= 0, "Invalid clock")
        return int(value)

    def _owner(self, owner):
        return owner_address(owner)

    def _slot(self, row):
        if row["snapshot"]:
            path = self.data / row["snapshot"]
            require(
                path.is_dir() and not path.is_symlink(),
                "Missing private lending snapshot",
            )
            return path
        return None

    def _row(self, owner):
        row = self.conn.execute(
            "SELECT * FROM owners WHERE owner=?", (owner,)
        ).fetchone()
        if row:
            return row
        self.conn.execute(
            "INSERT INTO owners(owner,instance) VALUES(?,?)", (owner, self.instance)
        )
        return self.conn.execute(
            "SELECT * FROM owners WHERE owner=?", (owner,)
        ).fetchone()

    @staticmethod
    def _public(raw, owner, instance, events=(), nonce=0):
        result = dict(raw)
        for key in (
            "cap",
            "supplied",
            "ownerBalance",
            "available",
            "receipts",
            "feeBalance",
            "feeSpent",
            "feePerAction",
        ):
            if key in result:
                result[key] = str(result[key])
        result.update(
            evmOwner=owner,
            instance=instance,
            profile=PROFILE,
            nonce=nonce,
            events=list(events),
        )
        return result

    @staticmethod
    def _event_snapshot(raw):
        """Stable, public-before/after accounting fields in raw asset units."""
        return {
            key: str(raw[key])
            for key in (
                "ownerBalance",
                "available",
                "receipts",
                "feeBalance",
                "feeSpent",
                "supplied",
                "cap",
            )
        }

    def _validate_vm(self, result, row):
        require(
            isinstance(result, dict) and "error" not in result,
            "Native lending did not return a state",
        )
        for name in ("owner", "agent", "vault", "asset", "head"):
            result[name] = _word(result.get(name), "native " + name)
        for name in ("created", "active"):
            require(type(result.get(name)) is bool, "Invalid native " + name)
        for name in (
            "decimals",
            "expiresAt",
            "cap",
            "supplied",
            "ownerBalance",
            "available",
            "receipts",
            "feeBalance",
            "feeSpent",
            "feePerAction",
            "version",
        ):
            result[name] = _uint(result.get(name), "native " + name)
        require(
            isinstance(result.get("symbol"), str) and result["symbol"],
            "Invalid native asset",
        )
        tx = result.get("txHash")
        require(
            tx is None
            or isinstance(tx, str)
            and re.fullmatch(r"0x[0-9a-f]{64}", tx.lower()),
            "Invalid native transaction",
        )
        require(
            result["supplied"] <= result["cap"],
            "Native lending exceeded its cumulative cap",
        )
        require(result["version"] >= row["version"], "Native lending version regressed")
        return result

    def _run(self, root, request):
        require(
            self.binary.is_file() and os.access(self.binary, os.X_OK),
            "Native lending is not enabled",
        )
        require(self.packages.is_dir(), "Native lending packages are not installed")
        try:
            proc = subprocess.run(
                [self.binary, str(root), str(self.packages)],
                input=encoded(request),
                text=True,
                capture_output=True,
                timeout=120,
                check=True,
            )
            result = json.loads(proc.stdout)
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            raise Invalid("Native lending execution failed") from error
        if isinstance(result, dict) and "error" in result:
            if request["op"] == "genesis":
                raise RuntimeError(result["error"])
            raise Invalid(
                "Move rejected the lending request. Check the amount, fee balance and delegation."
            )
        return result

    def _vm(self, row, request, *, fee_limit=None):
        slot = self._slot(row)
        with tempfile.TemporaryDirectory(dir=self.data, prefix=".lending-") as tmp:
            work = Path(tmp) / "vm"
            if slot:
                shutil.copytree(slot, work)
            elif self.genesis.exists():
                work.mkdir(mode=0o700)
                for name in ("ledger.bcs", "meta.json"):
                    shutil.copyfile(self.genesis / name, work / name)
            else:
                work.mkdir(mode=0o700)
            result = self._validate_vm(self._run(work, request), row)
            if slot:
                prior = json.loads(row["state"])
                paid = result["feeSpent"] - prior["feeSpent"]
                require(
                    paid == fee_limit
                    and result["feeBalance"]
                    == prior["feeBalance"] + request["feeBuffer"] - paid,
                    "Lending APT fee differs from review",
                )
                require(
                    all(
                        result[k] == prior[k]
                        for k in (
                            "owner",
                            "agent",
                            "vault",
                            "asset",
                            "symbol",
                            "decimals",
                        )
                    ),
                    "Lending vault identity changed",
                )
                require(
                    result["txHash"]
                    and result["version"] > row["version"]
                    and result["head"] != row["head"],
                    "Lending execution did not advance",
                )
            # Use a unique name so a failed SQLite transaction cannot prevent a retry.
            name = "vaults/" + os.urandom(20).hex()
            os.replace(work, self.data / name)
            result["_snapshot"] = name
            return result

    def _fresh(self, owner, row):
        # State and its immutable VM snapshot are committed together. Only
        # signed actions can change this isolated, supply-only reserve.
        if self._slot(row):
            return row, json.loads(row["state"])
        raw = self._vm(
            row, {"op": "state", "evmOwner": owner, "timestamp": self._now()}
        )
        name = raw.pop("_snapshot")
        self.conn.execute(
            "UPDATE owners SET snapshot=?,version=?,head=?,state=? WHERE owner=?",
            (name, raw["version"], raw["head"], encoded(raw), owner),
        )
        return self._row(owner), raw

    def state(self, owner):
        owner = self._owner(owner)
        with self.lock, self.conn:
            row = self._row(owner)
            row, raw = self._fresh(owner, row)
            events = [
                json.loads(item[0])
                for item in self.conn.execute(
                    "SELECT payload FROM events WHERE owner=? ORDER BY id DESC LIMIT 100",
                    (owner,),
                )
            ]
            return self._public(raw, owner, row["instance"], events, row["nonce"])

    def _canonical(
        self,
        row,
        raw,
        owner,
        body,
        now,
        *,
        signed_vault_expiry=None,
        signed_expires=None,
    ):
        require(
            isinstance(body, dict)
            and body.keys() <= {"op", "amount", "feeBuffer", "cap", "duration"},
            "Invalid lending request",
        )
        op = body.get("op")
        require(isinstance(op, str) and op in OPS, "Unsupported lending operation")
        amount, buffer, cap = (
            _uint(body.get(k, "0"), k) for k in ("amount", "feeBuffer", "cap")
        )
        duration = _uint(body.get("duration", 0), "duration", 0, 168)
        fee = _uint(raw["feePerAction"], "native fee")
        if op == "create":
            require(
                not raw["created"]
                and cap > 0
                and 1 <= duration <= 168
                and amount == buffer == 0,
                "Create requires a cap and duration",
            )
            vault_expires = (
                now + duration * 3600
                if signed_vault_expiry is None
                else _uint(signed_vault_expiry, "vault expiry")
            )
            require(now < vault_expires <= now + 168 * 3600, "Invalid vault expiry")
        else:
            require(raw["created"], "Create a lending vault first")
            require(
                duration == 0 and cap == 0, "This operation cannot change vault terms"
            )
            vault_expires = raw["expiresAt"]
            owner_recovery = op in ("emergency", "redeem", "revoke")
            require(
                owner_recovery or vault_expires > now, "Vault authority has expired"
            )
            require(owner_recovery or raw["active"], "Vault authority was revoked")
            if op in ("fund", "supply", "withdraw", "emergency", "redeem"):
                require(amount > 0, "Amount must be positive")
            else:
                require(amount == buffer == 0, "Revoke has no amount")
            if op not in ("fund", "emergency"):
                require(
                    buffer == 0, "Only funding or emergency recovery may top up APT"
                )
        # This cap is the maximum APT charged for this execution, never the supplied principal.
        fee_limit = 0 if op not in ACTION_OPS else fee
        deadline = (
            now + 600
            if op in ("emergency", "redeem", "revoke")
            else min(vault_expires, now + 600)
        )
        request_expires = (
            deadline
            if signed_expires is None
            else _uint(signed_expires, "request expiry")
        )
        require(now < request_expires <= deadline, "Invalid request expiry")
        return {
            "owner": owner,
            "origin": self.origin,
            "instance": row["instance"],
            "moveOwner": raw["owner"],
            "agent": raw["agent"],
            "vault": raw["vault"],
            "asset": raw["asset"],
            "operation": op,
            "amount": amount,
            "feeBuffer": buffer,
            "feeLimit": fee_limit,
            "cap": cap,
            "vaultExpiresAt": vault_expires,
            "expiresAt": request_expires,
            "nonce": row["nonce"],
            "version": row["version"],
            "head": row["head"],
        }

    @staticmethod
    def _typed(row, terms):
        return {
            "domain": {
                "name": "Ranvier Native Lending",
                "version": "1",
                "chainId": 1,
                "salt": row["instance"],
            },
            "primaryType": "LendingAction",
            "types": {
                name: [{"name": n, "type": t} for n, t in fields]
                for name, fields in (
                    ("EIP712Domain", DOMAIN),
                    ("LendingAction", TERMS),
                )
            },
            "message": terms,
        }

    def prepare(self, owner, body):
        owner = self._owner(owner)
        with self.lock, self.conn:
            row = self._row(owner)
            row, raw = self._fresh(owner, row)
            terms = self._canonical(row, raw, owner, body, self._now())
            typed = self._typed(row, terms)
            return {
                "typedData": typed,
                "feeLimit": str(terms["feeLimit"]),
                "expiresAt": terms["expiresAt"],
                "state": self._public(raw, owner, row["instance"], nonce=row["nonce"]),
            }

    def execute(self, owner, body, key):
        owner = self._owner(owner)
        require(
            isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", key),
            "Invalid idempotency key",
        )
        require(
            isinstance(body, dict) and isinstance(body.get("typedData"), dict),
            "Missing signed lending request",
        )
        signature = body.get("signature")
        require(
            isinstance(signature, str)
            and re.fullmatch(r"0x[0-9a-fA-F]{130}", signature),
            "Invalid signature",
        )
        request_hash = hashlib.sha256(encoded(body).encode()).hexdigest()
        with self.lock, self.conn:
            saved = self.conn.execute(
                "SELECT digest,response FROM requests WHERE owner=? AND key=?",
                (owner, key),
            ).fetchone()
            if saved:
                require(
                    saved["digest"] == request_hash,
                    "Idempotency key was used for another request",
                )
                return json.loads(saved["response"])
            row = self._row(owner)
            row, raw = self._fresh(owner, row)
            typed = body["typedData"]
            message = typed.get("message") if isinstance(typed, dict) else None
            require(isinstance(message, dict), "Missing signed message")
            # The vault expiry is separately signed.  Its whole-hour duration
            # can be recovered only for a first-time create request.
            if message.get("operation") == "create":
                now = self._now()
                duration = max(
                    1,
                    (_uint(message.get("vaultExpiresAt"), "vault expiry") - now + 3599)
                    // 3600,
                )
                canonical = self._canonical(
                    row,
                    raw,
                    owner,
                    {
                        "op": "create",
                        "amount": "0",
                        "feeBuffer": "0",
                        "cap": message.get("cap"),
                        "duration": duration,
                    },
                    now,
                    signed_vault_expiry=message.get("vaultExpiresAt"),
                    signed_expires=message.get("expiresAt"),
                )
            else:
                canonical = self._canonical(
                    row,
                    raw,
                    owner,
                    {
                        "op": message.get("operation"),
                        "amount": message.get("amount"),
                        "feeBuffer": message.get("feeBuffer"),
                        "cap": message.get("cap"),
                        "duration": 0,
                    },
                    self._now(),
                    signed_expires=message.get("expiresAt"),
                )
            expected = self._typed(row, canonical)
            require(
                encoded(typed) == encoded(expected),
                "Stale, altered or cross-vault signature",
            )
            require(canonical["expiresAt"] > self._now(), "Signed request expired")
            try:
                signer = Account.recover_message(
                    encode_typed_data(full_message=expected), signature=signature
                ).lower()
            except (ValueError, TypeError):
                raise Invalid("Invalid authorization") from None
            require(signer == owner, "Signature does not belong to this owner")
            vm_request = {
                "op": canonical["operation"],
                "evmOwner": owner,
                "timestamp": self._now(),
                "amount": canonical["amount"],
                "feeBuffer": canonical["feeBuffer"],
                "cap": canonical["cap"],
                "expiresAt": canonical["vaultExpiresAt"],
            }
            result = self._vm(row, vm_request, fee_limit=canonical["feeLimit"])
            next_nonce, next_version, next_head = (
                row["nonce"] + 1,
                result["version"],
                result["head"],
            )
            snapshot = result.pop("_snapshot")
            self.conn.execute(
                "UPDATE owners SET nonce=?,version=?,head=?,snapshot=?,state=? WHERE owner=?",
                (next_nonce, next_version, next_head, snapshot, encoded(result), owner),
            )
            event = {
                "time": self._now() * 1000,
                "op": canonical["operation"],
                "amount": str(canonical["amount"]),
                "feeBuffer": str(canonical["feeBuffer"]),
                "feeLimit": str(canonical["feeLimit"]),
                "feeCharged": str(result["feeSpent"] - raw["feeSpent"]),
                "txHash": result["txHash"],
                "version": result["version"],
                "before": self._event_snapshot(raw),
                "after": self._event_snapshot(result),
            }
            event["id"] = self.conn.execute(
                "INSERT INTO events(owner,payload) VALUES(?,?)", (owner, encoded(event))
            ).lastrowid
            self.conn.execute(
                "UPDATE events SET payload=? WHERE id=?", (encoded(event), event["id"])
            )
            events = [
                json.loads(item[0])
                for item in self.conn.execute(
                    "SELECT payload FROM events WHERE owner=? ORDER BY id DESC LIMIT 100",
                    (owner,),
                )
            ]
            response = self._public(result, owner, row["instance"], events, next_nonce)
            self.conn.execute(
                "INSERT INTO requests(owner,key,digest,response) VALUES(?,?,?,?)",
                (owner, key, request_hash, encoded(response)),
            )
        # COMMIT selects the new head first. In-flight requests only read
        # the active directory under self.lock; receipts keep their own data.
        shutil.rmtree(self.data / row["snapshot"], ignore_errors=True)
        return response

    def receipt(self, owner, index):
        owner = self._owner(owner)
        index = _uint(index, "receipt", 1)
        with self.lock:
            row = self.conn.execute(
                "SELECT payload FROM events WHERE owner=? AND id=?", (owner, index)
            ).fetchone()
            require(row is not None, "Receipt not found")
            return json.loads(row["payload"])

    def capabilities(self):
        return {
            "profile": PROFILE,
            "enabled": self.binary.is_file()
            and os.access(self.binary, os.X_OK)
            and self.packages.is_dir(),
            "operations": sorted(OPS),
            "proof": "none",
            "settlement": "local-test-only",
            "asset": "tUSDC",
        }
