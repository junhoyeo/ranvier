#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Bounded, in-memory EIP-712 sign-in challenges and owner sessions."""

from __future__ import annotations

import json
import re
import secrets
import subprocess
import threading
import time

from engine import Invalid, ROOT, require

ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")
HEX32 = re.compile(r"0x[a-f0-9]{64}")
TOKEN = re.compile(r"[a-f0-9]{64}")
TYPES = {
    "EIP712Domain": [
        {"name": "name", "type": "string"},
        {"name": "version", "type": "string"},
        {"name": "chainId", "type": "uint256"},
    ],
    "SignIn": [
        {"name": "owner", "type": "address"},
        {"name": "origin", "type": "string"},
        {"name": "audience", "type": "string"},
        {"name": "nonce", "type": "bytes32"},
        {"name": "issuedAt", "type": "uint64"},
        {"name": "expiresAt", "type": "uint64"},
    ],
}
VERIFIER = ROOT / "examples/typed-actions/verify-session.mjs"
MAX_CHALLENGES = 128
MAX_SESSIONS = 128
CHALLENGE_TTL = 300


def owner_address(value):
    require(isinstance(value, str) and ADDRESS.fullmatch(value), "Invalid owner")
    return value.lower()


class Sessions:
    """Single-process owner authentication; all secrets disappear on restart."""

    def __init__(self, origin: str, audience: str, *, ttl=1800, now=time.time):
        require(isinstance(origin, str) and origin, "Invalid origin")
        require(isinstance(audience, str) and audience, "Invalid audience")
        require(type(ttl) is int and 1 <= ttl <= 86400, "Invalid session TTL")
        self.origin = origin
        self.audience = audience
        self.ttl = ttl
        self.now = now
        self.challenges = {}
        self.sessions = {}
        self.lock = threading.Lock()

    def _now(self):
        value = self.now()
        require(isinstance(value, (int, float)) and value >= 0, "Invalid clock")
        return int(value)

    def _prune(self, current):
        self.challenges = {key: item for key, item in self.challenges.items() if item["expiresAt"] > current}
        self.sessions = {key: item for key, item in self.sessions.items() if item["expiresAt"] > current}

    def challenge(self, owner: str):
        owner = owner_address(owner)
        with self.lock:
            issued = self._now()
            self._prune(issued)
            require(len(self.challenges) < MAX_CHALLENGES, "Too many pending sign-in challenges")
            nonce = "0x" + secrets.token_hex(32)
            message = {
                "owner": owner,
                "origin": self.origin,
                "audience": self.audience,
                "nonce": nonce,
                "issuedAt": issued,
                "expiresAt": issued + min(self.ttl, CHALLENGE_TTL),
            }
            self.challenges[nonce] = message
            return {
                "typedData": {
                    "domain": {"name": "Ranvier Sign In", "version": "1", "chainId": 1},
                    "primaryType": "SignIn",
                    "types": TYPES,
                    "message": message,
                }
            }

    def authenticate(self, owner: str, nonce: str, signature: str):
        owner = owner_address(owner)
        require(isinstance(nonce, str) and HEX32.fullmatch(nonce), "Invalid sign-in nonce")
        require(
            isinstance(signature, str) and re.fullmatch(r"0x[0-9a-fA-F]{130}", signature), "Invalid signature"
        )
        with self.lock:
            current = self._now()
            self._prune(current)
            message = self.challenges.pop(nonce, None)  # Single use even if recovery fails.
            require(message is not None and message["owner"] == owner, "Unknown or expired sign-in challenge")
            require(message["expiresAt"] > current, "Expired sign-in challenge")
            payload = {
                "owner": owner,
                "domain": {"name": "Ranvier Sign In", "version": "1", "chainId": 1},
                "message": message,
                "signature": signature,
            }
            try:
                result = subprocess.run(
                    ["node", VERIFIER],
                    cwd=VERIFIER.parent,
                    input=json.dumps(payload, separators=(",", ":")),
                    text=True,
                    capture_output=True,
                    timeout=10,
                    check=True,
                )
                recovered = json.loads(result.stdout).get("recovered")
            except (OSError, subprocess.SubprocessError, ValueError, json.JSONDecodeError) as error:
                raise Invalid("Unable to verify sign-in") from error
            require(recovered == owner, "Sign-in signature does not match owner")
            require(len(self.sessions) < MAX_SESSIONS, "Too many active owner sessions")
            token = secrets.token_hex(32)
            expires = current + self.ttl
            self.sessions[token] = {"owner": owner, "expiresAt": expires}
            return {"token": token, "owner": owner, "expiresAt": expires}

    def owner(self, token: str):
        require(isinstance(token, str) and TOKEN.fullmatch(token), "Invalid session token")
        with self.lock:
            self._prune(self._now())
            session = self.sessions.get(token)
            require(session is not None, "Unknown or expired session")
            return session["owner"]

    def logout(self, token: str):
        require(isinstance(token, str) and TOKEN.fullmatch(token), "Invalid session token")
        with self.lock:
            self.sessions.pop(token, None)
