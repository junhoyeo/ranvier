"""Authentication for POST /v1/execute. The caller allowlist is local configuration."""

from __future__ import annotations

import re
import secrets
import sqlite3
import time
from contextlib import closing
from email.message import Message
from pathlib import Path
from typing import Mapping

from .hotkey import HotkeySigner, _check_identity, verify_hotkey_signature
from .models import canonical_json, sha256_hex

EXECUTE_PATH = "/v1/execute"
REQUEST_DOMAIN = b"ranvier/v1/execute-request\x00"
MAX_AGE_S = 60
FUTURE_SKEW_S = 5
PREFIX = "X-Ranvier-Request-"


class RequestAuthError(Exception):
    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


def request_message(method: str, path: str, body: bytes, sender: str, sender_scheme: str,
                    receiver: str, receiver_scheme: str, timestamp: int, nonce: str) -> bytes:
    return REQUEST_DOMAIN + canonical_json({
        "method": method, "path": path, "body_sha256": sha256_hex(body),
        "sender": sender, "sender_scheme": sender_scheme,
        "receiver": receiver, "receiver_scheme": receiver_scheme,
        "timestamp": timestamp, "nonce": nonce,
    })


def signed_request_headers(body: bytes, signer: HotkeySigner, receiver: str, receiver_scheme: str) -> dict[str, str]:
    sender = signer.public_key_hex()
    timestamp = int(time.time())
    nonce = secrets.token_hex(16)
    message = request_message("POST", EXECUTE_PATH, body, sender, signer.scheme, receiver, receiver_scheme, timestamp, nonce)
    return {
        PREFIX + "Sender": sender,
        PREFIX + "Receiver": receiver,
        PREFIX + "Timestamp": str(timestamp),
        PREFIX + "Nonce": nonce,
        PREFIX + "Signature": signer.sign(message),
    }


def _acceptance_time(timestamp: int, wall_time: int, last_accepted: int) -> int:
    # A backward clock adjustment must not reopen a window after its nonces were pruned.
    now = max(wall_time, last_accepted)
    if timestamp < now - MAX_AGE_S:
        raise RequestAuthError(401, "request_expired")
    if timestamp > now + FUTURE_SKEW_S:
        raise RequestAuthError(401, "request_in_future")
    return now


class ExecuteRequestAuth:
    def __init__(self, root: Path, receiver: str, receiver_scheme: str, authorized_callers: Mapping[str, str]) -> None:
        _check_identity(receiver, receiver_scheme)
        self.receiver = receiver
        self.receiver_scheme = receiver_scheme
        self.callers = dict(authorized_callers)
        for key, scheme in self.callers.items():
            _check_identity(key, scheme)
        self.db = root / "execute-nonces.sqlite3"
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS seen (receiver TEXT, sender TEXT, nonce TEXT, used_at INTEGER, "
                       "PRIMARY KEY (receiver, sender, nonce))")
            db.execute("CREATE INDEX IF NOT EXISTS seen_time ON seen (used_at)")

    def authorize(self, method: str, path: str, body: bytes, headers: Message) -> None:
        def field(name: str, pattern: str) -> str:
            values = headers.get_all(PREFIX + name, [])
            if not values:
                raise RequestAuthError(401, "missing_request_auth")
            if len(values) != 1 or not re.fullmatch(pattern, values[0]):
                raise RequestAuthError(401, "invalid_request_auth")
            return values[0]

        sender = field("Sender", r"[0-9a-f]{64}")
        receiver = field("Receiver", r"[0-9a-f]{64}")
        timestamp = int(field("Timestamp", r"0|[1-9][0-9]{0,11}"))
        nonce = field("Nonce", r"[0-9a-f]{32}")
        signature = field("Signature", r"[0-9a-f]{128}")
        if receiver != self.receiver:
            raise RequestAuthError(403, "wrong_receiver")
        scheme = self.callers.get(sender)
        if scheme is None:
            raise RequestAuthError(403, "unauthorized_caller")
        message = request_message(method, path, body, sender, scheme, receiver, self.receiver_scheme, timestamp, nonce)
        if not verify_hotkey_signature(sender, scheme, message, signature):
            raise RequestAuthError(401, "invalid_signature")
        try:
            self._consume(sender, nonce, timestamp)
        except sqlite3.Error as exc:
            raise RequestAuthError(503, "replay_store_unavailable") from exc

    def _consume(self, sender: str, nonce: str, timestamp: int) -> None:
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            last_time, = db.execute("SELECT max(used_at) FROM seen").fetchone()
            now = _acceptance_time(timestamp, int(time.time()), last_time or 0)
            db.execute("DELETE FROM seen WHERE used_at < ?", (now - MAX_AGE_S - FUTURE_SKEW_S,))
            try:
                db.execute("INSERT INTO seen VALUES (?, ?, ?, ?)", (self.receiver, sender, nonce, now))
            except sqlite3.IntegrityError as exc:
                raise RequestAuthError(409, "request_replayed") from exc
