"""Signed requests to the job board."""

from __future__ import annotations

import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from bittensor import http_auth
from bittensor.sp_core import CRYPTO_SR25519, verify

from .ledger import FILES


class Refused(ValueError):
    """The board answered, but did not accept the request."""


class Client:
    def __init__(self, url: str, board: str, signer=None):
        self.url, self.board, self.signer = url.rstrip("/"), board, signer

    def call(self, method: str, path: str, body: bytes = b"") -> bytes:
        headers = {}
        if self.signer:
            headers = http_auth.sign(self.signer, method=method, path=path, body=body, receiver_ss58=self.board)
        request = Request(self.url + path, data=body if method == "POST" else None, headers=headers, method=method)
        try:
            with urlopen(request, timeout=60) as reply:
                return reply.read()
        except HTTPError as error:
            with error:
                raise Refused(f"{error.code} {error.read(400).decode(errors='replace')}") from None

    def json(self, method: str, path: str, body: bytes = b"") -> dict:
        return json.loads(self.call(method, path, body))

    def post(self, statement: bytes, files: dict[str, bytes]) -> str:
        """Ask the subnet to prove a batch. Posting the same one again returns the same job."""
        batch = dict(statement=statement.hex(), files={name: files[name].hex() for name in FILES})
        return self.json("POST", "/v1/jobs", json.dumps(batch).encode())["job"]

    def proof(self, job: str) -> bytes | None:
        proof = self.json("GET", f"/v1/jobs/{job}")["proof"]
        return bytes.fromhex(proof) if proof else None

    def log(self, first: int) -> dict:
        page = self.json("GET", f"/v1/log?from={first}")
        signed = f"ranvier/log/1\n{page['n']}\n{page['head']}".encode()
        if not verify(signed, bytes.fromhex(page["signature"]), self.board, CRYPTO_SR25519):
            raise Refused("the board did not sign this log")
        return page
