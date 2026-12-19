# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Loopback-only coverage for the disposable test-credit web gateway."""

import http.client
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/autopilot"))

from engine import Invalid  # noqa: E402
from testnet_app import (  # noqa: E402
    APP_META,
    WindowLimiter,
    make_server,
    public_files,
    validate_data_dir,
)

ORIGIN = "https://ranvier.test"


class Engine:
    def permitted(self, _owner):
        return True


class TestMarketApp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.site = self.root / "public"
        app = self.site / "app"
        (self.site / "assets/fonts").mkdir(parents=True)
        (self.site / "assets/ranvier.svg").write_text("<svg/>")
        (self.site / "assets/ranvier-ink.svg").write_text("<svg/>")
        (self.site / "assets/fonts/Geist.woff2").write_bytes(b"font")
        app.mkdir()
        (app / "index.html").write_text(
            "<html><head><title>Test</title></head><body>ok</body></html>"
        )
        (app / "bootstrap.js").write_text("console.log('ok')")
        (app / "verify.wasm").write_bytes(b"wasm")
        self.server = make_server(Engine(), port=0, origin=ORIGIN, site=self.site)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, method, path, headers=None):
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_port, timeout=10
        )
        try:
            connection.request(method, path, headers=headers or {})
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def test_static_surface_injects_once_and_does_not_expose_site(self):
        status, headers, body = self.request("GET", "/app/")
        self.assertEqual(status, 200)
        self.assertEqual(body.decode().count(APP_META), 1)
        self.assertIn("wasm-unsafe-eval", headers["Content-Security-Policy"])
        self.assertEqual(self.request("GET", "/")[0], 200)
        self.assertEqual(self.request("GET", "/app/../index.html")[0], 404)
        self.assertEqual(self.request("GET", "/assets/fonts/Geist.woff2")[0], 200)
        self.assertEqual(self.request("GET", "/assets/not-public.png")[0], 404)
        self.assertEqual(self.request("POST", "/app/")[0], 405)

    def test_api_requires_expected_origin_or_browser_same_origin_context(self):
        self.assertEqual(self.request("GET", "/api/v1/state")[0], 401)
        self.assertEqual(
            self.request("GET", "/api/v1/state", {"Sec-Fetch-Site": "same-origin"})[0],
            401,
        )
        self.assertEqual(
            self.request("GET", "/api/v1/state", {"Origin": "https://other.test"})[0],
            403,
        )

    def test_static_symlinks_and_private_existing_data_are_rejected(self):
        (self.site / "app/linked.js").symlink_to(self.site / "app/bootstrap.js")
        with self.assertRaises(Invalid):
            public_files(self.site)
        data = self.root / "private"
        data.mkdir(mode=0o755)
        os.chmod(data, 0o755)
        with self.assertRaises(Invalid):
            validate_data_dir(data, site=self.site)

    def test_limiter_bounds_a_window(self):
        now = [0]
        limiter = WindowLimiter(count=2, seconds=10, now=lambda: now[0])
        self.assertTrue(limiter.allow())
        self.assertTrue(limiter.allow())
        self.assertFalse(limiter.allow())
        now[0] = 10
        self.assertTrue(limiter.allow())


if __name__ == "__main__":
    unittest.main()
