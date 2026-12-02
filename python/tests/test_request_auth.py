"""Local contract for authenticated execute requests; no external node or wallet."""

import http.client
import json
import time
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
from threading import Barrier

import pytest

from helpers import chain, compile_batch, transfer
from ranvier import Ed25519Hotkey, Miner, SignedHttpServer, canonical_json
from ranvier.request_auth import (
    EXECUTE_PATH, MAX_AGE_S, PREFIX, ExecuteRequestAuth, RequestAuthError,
    _acceptance_time, request_message, signed_request_headers,
)


def _post(server, body, headers):
    conn = http.client.HTTPConnection(*server.address)
    try:
        conn.request("POST", EXECUTE_PATH, body=body, headers=headers)
        response = conn.getresponse()
        return response.status, json.load(response)
    finally:
        conn.close()


def test_execute_rejection_codes_and_durable_replay(archive, worker, hotkey) -> None:
    manifest = compile_batch(chain(archive), [transfer("alice", "bob", 1)])
    body = canonical_json({"manifest": manifest.to_dict()})
    miner = Miner(archive, worker, hotkey)
    caller = Ed25519Hotkey()
    allow = {caller.public_key_hex(): caller.scheme}
    receiver = hotkey.public_key_hex()
    def sign(key=caller, to=receiver, *, timestamp=None):
        headers = signed_request_headers(body, key, to, hotkey.scheme)
        if timestamp is not None:
            headers[PREFIX + "Timestamp"] = str(timestamp)
            headers[PREFIX + "Signature"] = key.sign(request_message(
                "POST", EXECUTE_PATH, body, key.public_key_hex(), key.scheme, to, hotkey.scheme,
                timestamp, headers[PREFIX + "Nonce"],
            ))
        return headers

    now = int(time.time())
    expired = sign(timestamp=now - 600)
    future = sign(timestamp=now + 600)
    with SignedHttpServer(miner, authorized_callers=allow) as server:
        assert _post(server, body, {}) == (401, {"error": "missing_request_auth"})
        assert _post(server, body, future) == (401, {"error": "request_in_future"})
        assert _post(server, body, expired) == (401, {"error": "request_expired"})
        assert _post(server, body, sign(to=caller.public_key_hex())) == (403, {"error": "wrong_receiver"})
        assert _post(server, body, sign(key=Ed25519Hotkey())) == (403, {"error": "unauthorized_caller"})
        valid = sign()
        assert _post(server, body + b" ", valid) == (401, {"error": "invalid_signature"})
        assert archive.list_digests("receipt") == []
        assert _post(server, body, valid)[0] == 200
        assert _post(server, body, valid) == (409, {"error": "request_replayed"})

    # A fresh server, listening on a new port but using the same miner archive.
    with SignedHttpServer(miner, authorized_callers=allow) as restarted:
        assert _post(restarted, body, valid) == (409, {"error": "request_replayed"})
        assert _post(restarted, body, sign())[0] == 200


def test_acceptance_window_does_not_move_backwards() -> None:
    wall = 1_000
    last_accepted = wall + MAX_AGE_S
    assert _acceptance_time(wall, wall, last_accepted) == last_accepted
    with pytest.raises(RequestAuthError, match="request_expired"):
        _acceptance_time(wall - 1, wall, last_accepted)


def test_same_nonce_can_only_be_consumed_once(archive, hotkey) -> None:
    caller = Ed25519Hotkey()
    receiver = hotkey.public_key_hex()
    allow = {caller.public_key_hex(): caller.scheme}
    headers = Message()
    body = b"{}"
    for name, value in signed_request_headers(body, caller, receiver, hotkey.scheme).items():
        headers[name] = value
    gate = Barrier(2)

    def accept(auth):
        gate.wait(timeout=5)
        try:
            auth.authorize("POST", EXECUTE_PATH, body, headers)
        except RequestAuthError as exc:
            return exc.reason
        return "accepted"

    handlers = [ExecuteRequestAuth(archive.root, receiver, hotkey.scheme, allow) for _ in range(2)]
    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(accept, handlers)) == ["accepted", "request_replayed"]
