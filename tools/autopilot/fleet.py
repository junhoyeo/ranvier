# SPDX-License-Identifier: AGPL-3.0-or-later
"""One independently signed Move ledger and agent per authenticated wallet."""

from concurrent.futures import ThreadPoolExecutor
import fcntl
import logging
from pathlib import Path
import re
import threading
import time

from engine import ARTIFACTS, NATIVE, Engine, PROOF_QUEUE_LIMIT, require

ADDRESS = re.compile(r"0x[0-9a-f]{40}")


class VaultFleet:
    def __init__(self, root, binary=NATIVE, packages=ARTIFACTS, *, capacity=8, allowlist=(), factory=Engine):
        self.root = Path(root).resolve()
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.lease = (self.root / "fleet.lock").open("a")
        try:
            fcntl.flock(self.lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.lease.close()
            raise RuntimeError("A wallet gateway already owns this directory") from None
        self.vaults = self.root / "vaults"
        require(not self.vaults.is_symlink(), "Unsafe vault directory")
        self.vaults.mkdir(mode=0o700, exist_ok=True)
        self.allowlist = frozenset(owner.lower() for owner in allowlist)
        require(all(ADDRESS.fullmatch(owner) for owner in self.allowlist), "Invalid wallet allowlist")
        require(1 <= capacity <= 64, "Capacity must be between 1 and 64 wallets")
        self.capacity = capacity
        self.lock = threading.Lock()
        self.engines = {}
        self.starting = {}
        self.factory, self.binary, self.packages = factory, binary, packages
        self.executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="vault")
        self.scheduled = set()
        self.creating = threading.BoundedSemaphore(2)
        self.writes = {}
        self.trading = threading.BoundedSemaphore(3)
        # Load persisted schedules before receiving any browser traffic. Removing
        # an address from the allowlist also keeps that agent stopped on restart.
        existing = [path for path in sorted(self.vaults.iterdir()) if re.fullmatch("[a-f0-9]{40}", path.name)]
        require(len(existing) <= capacity, "Existing wallets exceed the configured capacity")
        for path in existing:
            owner = "0x" + path.name
            if self.permitted(owner):
                self.engine_for(owner)
            else:
                require(
                    not path.is_symlink() and (path / "autopilot.sqlite").is_file(), "Invalid stored vault"
                )
                self._pause_removed(path)

    def _pause_removed(self, path):
        import sqlite3
        from contextlib import closing

        database = path / "autopilot.sqlite"
        require(not database.is_symlink(), "Invalid stored ledger")
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("UPDATE vault SET automatic=0,next_run=0")

    def permitted(self, owner):
        return (
            isinstance(owner, str)
            and bool(ADDRESS.fullmatch(owner))
            and (not self.allowlist or owner in self.allowlist)
        )

    def engine_for(self, owner):
        require(self.permitted(owner), "This wallet is not enabled on this engine")
        path = self.vaults / owner[2:]
        with self.lock:
            if owner in self.engines:
                return self.engines[owner]
            require(owner not in self.starting, "Your vault is opening. Retry shortly.")
            require(
                not path.is_symlink() and not (path / "autopilot.sqlite").is_symlink(),
                "Invalid vault directory",
            )
            if not path.exists():
                require(
                    len(list(self.vaults.iterdir())) < self.capacity, "All private vault slots are in use"
                )
                path.mkdir(mode=0o700)
            self.starting[owner] = True
        try:
            with self.creating:
                engine = self.factory(path, self.binary, self.packages)
            # Factories may return Engine subclasses; opt in by property rather
            # than changing their constructor contract.
            engine.proof_queue_limit = PROOF_QUEUE_LIMIT
            if engine._head()["owner"] not in (None, owner):
                engine.conn.close()
                raise RuntimeError("Stored wallet and ledger owner differ")
            with self.lock:
                self.engines[owner] = engine
            return engine
        finally:
            with self.lock:
                del self.starting[owner]

    def post(self, owner, route, body, key):
        require(isinstance(body, dict), "Expected a JSON object")
        if route in ("mandates/prepare", "mandates"):
            try:
                claimed = (
                    body.get("owner")
                    if route == "mandates/prepare"
                    else body["typedData"]["message"]["owner"]
                )
            except (TypeError, KeyError):
                claimed = None
            require(
                isinstance(claimed, str) and claimed.lower() == owner, "Mandate belongs to a different wallet"
            )
        else:
            require("owner" not in body, "The session selects your vault")
        engine = self.engine_for(owner)
        if route not in ("actions", "mandates", "quotes"):
            return engine.post(route, body, key)
        # Keep emergency revocation available when trade work is saturated.
        if route == "mandates" and body["typedData"]["message"].get("action") == "Revoke":
            return engine.post(route, body, key)
        with self.lock:
            now = time.monotonic()
            recent = [t for t in self.writes.get(owner, []) if now - t < 60]
            require(len(recent) < 20, "Wallet transaction limit reached. Retry in a minute.")
            self.writes[owner] = [*recent, now]
        require(self.trading.acquire(blocking=False), "Trade processing is busy. Retry shortly.")
        try:
            return engine.post(route, body, key)
        finally:
            self.trading.release()

    def _advance(self, owner, engine):
        try:
            engine.tick()
            engine.flush()
        except Exception:
            logging.exception("Paused a vault after its scheduled transaction failed")
            engine.pause_on_failure()
        finally:
            with self.lock:
                self.scheduled.discard(owner)

    def schedule(self, stopping):
        while not stopping.wait(1):
            with self.lock:
                for owner, engine in self.engines.items():
                    if owner not in self.scheduled:
                        self.scheduled.add(owner)
                        self.executor.submit(self._advance, owner, engine)

    def close(self):
        self.executor.shutdown(wait=True)
        for engine in self.engines.values():
            engine.conn.close()
        self.lease.close()
