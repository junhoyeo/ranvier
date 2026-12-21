# SPDX-License-Identifier: AGPL-3.0-or-later
"""A session selects the only wallet a client can operate, including before the first grant."""

import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest

from engine import Invalid
from fleet import VaultFleet
from relay import Relay
from server import serve
from test_relay import NOW, SECRET, header
from sessions import Sessions
from test_sessions import OWNER, signature

ORIGIN = "https://ranvier.test"
OTHER = "0x" + "2" * 40


class Gateway(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.fleet = VaultFleet(self.root, capacity=1, allowlist=[OWNER])
        self.addCleanup(self.fleet.close)
        sessions = Sessions(ORIGIN, "https://engine.test")
        self.server = serve(self.fleet, 0, {ORIGIN}, ORIGIN, sessions=sessions)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, route, body=None, token="", origin=ORIGIN, relay=None):
        headers = {"Content-Type": "application/json", "Origin": origin, "Idempotency-Key": "gateway-test"}
        if relay:
            headers["X-Ranvier-Relay"] = relay
        if token:
            headers["Authorization"] = "Bearer " + token
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=60)
        try:
            connection.request(
                "GET" if body is None else "POST",
                "/api/v1/" + route,
                None if body is None else json.dumps(body),
                headers,
            )
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    def test_relay_requires_fresh_signed_body_and_wallet_session(self):
        self.server.relay = Relay(SECRET, now=lambda: NOW)
        route = "session/challenge"
        body = {"owner": OWNER}
        signed = header(
            path="/api/v1/" + route,
            origin=ORIGIN,
            body=json.dumps(body),
            authorization="",
            idempotency="gateway-test",
        )
        self.assertEqual(self.request(route, body)[0], 401)
        self.assertEqual(self.request(route, {"owner": OTHER}, relay=signed)[0], 401)
        self.assertEqual(self.request(route, body, relay=signed)[0], 200)
        self.assertEqual(self.request(route, body, relay=signed)[0], 401)
        read = header(
            method="GET",
            path="/api/v1/state",
            origin=ORIGIN,
            body="",
            authorization="",
            idempotency="gateway-test",
            nonce="c" * 32,
        )
        self.assertEqual(self.request("state", relay=read), (401, {"error": "Sign in with your wallet"}))
        self.assertEqual(list((self.root / "vaults").iterdir()), [])

    def test_owner_selection_and_logout(self):
        self.assertEqual(self.request("state")[0], 401)
        self.assertEqual(self.request("receipts/2/chain")[0], 401)
        self.assertEqual(
            self.request("session/challenge", {"owner": OWNER}, origin="https://other.example")[0], 403
        )
        status, challenge = self.request("session/challenge", {"owner": OWNER})
        self.assertEqual(status, 200)
        login = {
            "owner": OWNER,
            "nonce": challenge["typedData"]["message"]["nonce"],
            "signature": signature(challenge),
        }
        status, session = self.request("session/login", login)
        self.assertEqual(status, 200)
        token = session["token"]
        self.assertEqual(self.request("session/login", login)[0], 400)
        for route, payload in [
            ("mandates/prepare", {"owner": OTHER}),
            ("mandates", {"typedData": {"message": {"owner": OTHER}}}),
            ("agent", {"owner": OTHER}),
            ("actions", {"owner": OTHER}),
        ]:
            self.assertEqual(self.request(route, payload, token)[0], 400)
        self.assertEqual(list((self.root / "vaults").iterdir()), [])
        self.assertEqual(self.request("session/logout", {}, token)[0], 200)
        self.assertEqual(self.request("state", token=token)[0], 401)
        self.assertEqual(self.request("receipts/2/chain", token=token)[0], 401)

    def test_writer_lease_and_allowlist(self):
        with self.assertRaisesRegex(RuntimeError, "already owns"):
            VaultFleet(self.root)
        with self.assertRaises(Invalid):
            self.fleet.engine_for(OTHER)
        self.assertEqual(list((self.root / "vaults").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
