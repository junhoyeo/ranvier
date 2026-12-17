# SPDX-License-Identifier: AGPL-3.0-or-later
"""HTTP-level tests for the explicitly paired browser runtime."""

import http.client
import tempfile
import threading
import unittest
from pathlib import Path
import argparse

from server import pair_token, paired_origin, serve


PAIR_ORIGIN = "https://ranvier.example"
TOKEN = "a" * 64


class StubEngine:
    def state(self):
        return {"ok": True}


class PairingHTTP(unittest.TestCase):
    def setUp(self):
        self.server = serve(
            StubEngine(), 0, {PAIR_ORIGIN}, pair_origin=PAIR_ORIGIN, token=TOKEN, paired_only=True
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(self, method, path="/api/v1/state", headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=2)
        connection.request(method, path, headers=headers or {})
        response = connection.getresponse()
        payload = response.read()
        headers = dict(response.getheaders())
        connection.close()
        return response.status, headers, payload

    def test_paired_origin_needs_exact_bearer_token(self):
        status, _, _ = self.request("GET", headers={"Origin": PAIR_ORIGIN})
        self.assertEqual(status, 401)
        status, _, _ = self.request(
            "GET", headers={"Origin": PAIR_ORIGIN, "Authorization": "Bearer " + "A" * 64}
        )
        self.assertEqual(status, 401)
        status, headers, body = self.request(
            "GET", headers={"Origin": PAIR_ORIGIN, "Authorization": "Bearer " + TOKEN}
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, b'{"ok":true}')
        self.assertEqual(headers["Access-Control-Allow-Origin"], PAIR_ORIGIN)

    def test_originless_requests_also_need_pairing_secret(self):
        status, _, _ = self.request("GET")
        self.assertEqual(status, 401)
        status, _, _ = self.request("GET", headers={"Authorization": "Bearer " + TOKEN})
        self.assertEqual(status, 200)

    def test_preflight_is_narrow_and_private_network_capable(self):
        status, headers, _ = self.request(
            "OPTIONS",
            headers={
                "Origin": PAIR_ORIGIN,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "authorization, content-type, idempotency-key",
                "Access-Control-Request-Private-Network": "true",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers["Access-Control-Allow-Origin"], PAIR_ORIGIN)
        self.assertEqual(
            headers["Access-Control-Allow-Headers"], "Authorization, Content-Type, Idempotency-Key"
        )
        self.assertEqual(headers["Access-Control-Allow-Private-Network"], "true")
        status, _, _ = self.request(
            "OPTIONS",
            headers={
                "Origin": PAIR_ORIGIN,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "authorization, x-not-allowed",
            },
        )
        self.assertEqual(status, 400)

    def test_rejects_local_and_untrusted_origins_in_paired_only_mode(self):
        status, headers, _ = self.request(
            "GET", headers={"Origin": "http://127.0.0.1:4321", "Authorization": "Bearer " + TOKEN}
        )
        self.assertEqual(status, 403)
        self.assertNotIn("Access-Control-Allow-Origin", headers)
        status, _, _ = self.request(
            "OPTIONS",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "GET",
            },
        )
        self.assertEqual(status, 403)

    def test_query_strings_are_not_a_credential_transport(self):
        status, _, _ = self.request(
            "GET", "/api/v1/state?token=" + TOKEN, {"Authorization": "Bearer " + TOKEN}
        )
        self.assertEqual(status, 404)


class PairFile(unittest.TestCase):
    def test_creates_restrictive_secret_and_validates_origins(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "pair.secret"
            value = pair_token(path)
            self.assertRegex(value, r"^[a-f0-9]{64}$")
            self.assertEqual(pair_token(path), value)
            self.assertEqual((path.stat().st_mode & 0o777), 0o600)
        self.assertEqual(paired_origin(PAIR_ORIGIN), PAIR_ORIGIN)
        for invalid in (
            "http://ranvier.example",
            "https://ranvier.example/app",
            "https://user@ranvier.example",
        ):
            with self.assertRaises(argparse.ArgumentTypeError):
                paired_origin(invalid)


if __name__ == "__main__":
    unittest.main()
