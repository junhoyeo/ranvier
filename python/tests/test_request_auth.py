"""Local contract for authenticated execute requests; no external node or wallet."""

import http.client
import json
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
from threading import Barrier

from helpers import chain, compile_batch, transfer
from ranvier import Ed25519Hotkey, Miner, SignedHttpServer, canonical_json
from ranvier.request_auth import EXECUTE_PATH, ExecuteRequestAuth, RequestAuthError, signed_request_headers


def _post(server, body, headers):
    conn = http.client.HTTPConnection(*server.address)
    try:
        conn.request("POST", EXECUTE_PATH, body=body, headers=headers)
        response = conn.getresponse()
        return response.status, json.load(response)
    finally:
        conn.close()


def test_execute_rejection_codes_and_durable_replay(archive, worker, hotkey, monkeypatch) -> None:
    manifest = compile_batch(chain(archive), [transfer("alice", "bob", 1)])
    body = canonical_json({"manifest": manifest.to_dict()})
    miner = Miner(archive, worker, hotkey)
    caller = Ed25519Hotkey()
    allow = {caller.public_key_hex(): caller.scheme}
    receiver = hotkey.public_key_hex()
    clock = 1_700_000_000
    monkeypatch.setattr("ranvier.request_auth.time.time", lambda: clock)

    def sign(key=caller, to=receiver):
        return signed_request_headers(body, key, to, hotkey.scheme)

    expired = sign()
    clock += 67
    future = sign()
    clock -= 6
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
        # A later accepted request permits pruning. A backward clock adjustment
        # must not let the old signed request become valid again.
        clock += 66
        assert _post(restarted, body, sign())[0] == 200
        clock -= 66
        assert _post(restarted, body, valid) == (401, {"error": "request_expired"})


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
