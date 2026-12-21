#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Optional replay-safe origin integrity header verifier for a local relay."""

import hashlib
import hmac
import re
import threading
import time

from engine import require

SECRET = re.compile(r"[a-f0-9]{64}")
HEADER = re.compile(r"v1:([0-9]{1,12}):([a-f0-9]{32}):([a-f0-9]{64})")
MAX_NONCES = 1024
WINDOW_SECONDS = 30


class Relay:
    """Verify one compact HMAC header and reject replay without retaining request bodies."""

    def __init__(self, secret: str, *, now=time.time):
        require(isinstance(secret, str) and SECRET.fullmatch(secret), "Invalid relay secret")
        self.key = bytes.fromhex(secret)
        self.now = now
        self.nonces = {}
        self.lock = threading.Lock()

    def _now(self):
        value = self.now()
        require(isinstance(value, (int, float)) and value >= 0, "Invalid clock")
        return int(value)

    @staticmethod
    def _input(timestamp, nonce, method, path, origin, authorization, idempotency, body):
        require(
            all(isinstance(value, str) for value in (method, path, origin, authorization, idempotency)),
            "Invalid relay request",
        )
        require(isinstance(body, bytes), "Invalid relay body")
        return "\n".join(
            [
                "v1",
                timestamp,
                nonce,
                method,
                path,
                origin,
                authorization,
                idempotency,
                hashlib.sha256(body).hexdigest(),
            ]
        ).encode()

    def accept(
        self,
        method: str,
        path: str,
        origin: str,
        authorization: str,
        idempotency: str,
        body: bytes,
        header: str,
    ):
        """Return true exactly once for an authenticated, fresh request; otherwise fail closed."""
        try:
            require(isinstance(header, str), "Invalid relay header")
            match = HEADER.fullmatch(header)
            require(match is not None, "Invalid relay header")
            timestamp, nonce, signature = match.groups()
            require(timestamp == "0" or not timestamp.startswith("0"), "Invalid relay timestamp")
            issued = int(timestamp)
            current = self._now()
            require(abs(current - issued) <= WINDOW_SECONDS, "Expired relay header")
            expected = hmac.new(
                self.key,
                self._input(timestamp, nonce, method, path, origin, authorization, idempotency, body),
                hashlib.sha256,
            ).hexdigest()
            require(hmac.compare_digest(signature, expected), "Invalid relay signature")
            with self.lock:
                self.nonces = {key: expires for key, expires in self.nonces.items() if expires > current}
                require(nonce not in self.nonces, "Replayed relay header")
                require(len(self.nonces) < MAX_NONCES, "Too many relay requests")
                # Preserve the nonce through a future-dated header's full inclusive acceptance window.
                self.nonces[nonce] = issued + WINDOW_SECONDS + 1
            return True
        except (TypeError, ValueError):
            return False
