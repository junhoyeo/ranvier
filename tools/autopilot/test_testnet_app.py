# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Loopback-only coverage for the disposable test-credit web gateway."""

import base64
from functools import cached_property
import hashlib
import http.client
import json
import os
import sqlite3
from pathlib import Path
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/autopilot"))
sys.path.insert(0, str(ROOT / "tools/autopilot/deploy"))

from engine import Invalid  # noqa: E402
from share_market import snapshot  # noqa: E402
from testnet_app import (  # noqa: E402
    APP_META,
    WindowLimiter,
    make_server,
    public_files,
    validate_data_dir,
)

ORIGIN = "https://ranvier.test"


class Engine:
    def pool_info(self):
        return {"pool": "protected", "feeRate": 500}

    def permitted(self, _owner):
        return True

    def engine_for(self, _owner):
        return self

    def state(self):
        return {}


class Lending:
    def __init__(self):
        self.calls = []

    def capabilities(self):
        return {"profile": "ranvier-native-lending-v1", "enabled": True}

    def state(self, owner):
        self.calls.append(("state", owner))
        return {"evmOwner": owner, "events": []}

    def prepare(self, owner, body):
        self.calls.append(("prepare", owner, body))
        return {"typedData": {"message": {"owner": owner}}}

    def execute(self, owner, body, key):
        self.calls.append(("execute", owner, body, key))
        return {"evmOwner": owner, "events": [{"id": 1}]}

    def receipt(self, owner, index):
        self.calls.append(("receipt", owner, index))
        return {"id": index, "owner": owner}


class Sessions:
    origin = ORIGIN

    def owner(self, token):
        if token == "good":
            return "0x1111111111111111111111111111111111111111"
        raise Invalid("Unknown session")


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
        (self.site / "assets/logos").mkdir()
        for logo in ("btc", "usdc", "aave"):
            (self.site / f"assets/logos/{logo}.webp").write_bytes(b"logo")
        app.mkdir()
        (app / "index.html").write_text(
            "<html><head><title>Test</title></head><body>ok</body></html>"
        )
        (app / "bootstrap.js").write_text("console.log('ok')")
        (app / "verify.wasm").write_bytes(b"wasm")

    @cached_property
    def server(self):
        server = make_server(Engine(), port=0, origin=ORIGIN, site=self.site)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def request(self, method, path, headers=None, body=None):
        connection = http.client.HTTPConnection(
            "127.0.0.1", self.server.server_port, timeout=10
        )
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def test_static_surface_injects_once_and_does_not_expose_site(self):
        status, headers, body = self.request("GET", "/app/")
        self.assertEqual(status, 200)
        self.assertEqual(body.decode().count(APP_META), 1)
        self.assertIn("wasm-unsafe-eval", headers["Content-Security-Policy"])
        self.assertNotIn("sha256-", headers["Content-Security-Policy"])
        self.assertEqual(self.request("GET", "/")[0], 200)
        self.assertEqual(self.request("GET", "/app/../index.html")[0], 404)
        self.assertEqual(self.request("GET", "/assets/fonts/Geist.woff2")[0], 200)
        status, headers, _ = self.request("GET", "/assets/logos/usdc.webp")
        self.assertEqual((status, headers["Content-Type"]), (200, "image/webp"))
        self.assertEqual(self.request("GET", "/assets/logos/aave.webp")[0], 404)
        self.assertEqual(self.request("GET", "/assets/not-public.png")[0], 404)
        self.assertEqual(self.request("POST", "/app/")[0], 405)

    def test_next_export_snapshot_and_script_policy(self):
        init = " (self.__next_f=self.__next_f||[]).push([0]);\n"
        data = 'self.__next_f.push([1,"대시보드 &amp; \\u003c"]);'
        page = (
            '<html><head><script async src="/_next/static/chunks/abc.js">ignored()</script>'
            f"<script>{init}</script></head><body><script>{data}</script></body></html>"
        )
        (self.site / "app/index.html").write_text(page)
        resources = {
            "/app/sheets.css": "text/css",
            "/app/lending.css": "text/css",
            "/_next/static/chunks/abc.js": "text/javascript",
            "/_next/static/chunks/abc.css": "text/css",
            "/_next/static/media/next.woff2": "font/woff2",
        }
        excluded = (
            "/index.html",
            "/app/other.html",
            "/app/index.txt",
            "/_next/static/chunks/abc.js.map",
            "/_next/static/.private/key.js",
            "/_next/static/manifest.json",
            "/_next/static/index.html",
            "/_next/server/app.js",
        )
        for route in (*resources, *excluded):
            path = self.site / route.lstrip("/")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(route)
        target = self.root / "snapshot"
        snapshot(self.site, target, lending=True)
        self.assertEqual((target / "app/index.html").read_text(), page)
        self.site = target
        status, headers, body = self.request("GET", "/app/?wallet&native")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(body.decode(), page.replace("<head>", "<head>" + APP_META))
        policy = headers["Content-Security-Policy"]
        sources = policy.split("script-src ")[1].split(";")[0].split()
        hashes = {
            "'sha256-"
            + base64.b64encode(hashlib.sha256(s.encode()).digest()).decode()
            + "'"
            for s in (init, data)
        }
        self.assertEqual(set(sources), {"'self'", "'wasm-unsafe-eval'", *hashes})
        for route, mime in resources.items():
            with self.subTest(route=route):
                status, headers, body = self.request("GET", route + "?v=1")
                self.assertEqual(status, 200)
                self.assertEqual(body.decode(), route)
                self.assertEqual(headers["Content-Type"].split(";")[0], mime)
                self.assertNotIn("sha256-", headers["Content-Security-Policy"])
        for route in excluded:
            with self.subTest(route=route):
                self.assertFalse((target / route.lstrip("/")).exists())
                self.assertEqual(self.request("GET", route)[0], 404)

    def test_snapshot_requires_dashboard_and_rejects_next_symlinks(self):
        target = self.root / "snapshot"
        with self.assertRaisesRegex(RuntimeError, "website"):
            snapshot(self.site, target)
        (self.site / "app/sheets.css").touch()
        with self.assertRaisesRegex(RuntimeError, "Lending"):
            snapshot(self.site, target, lending=True)
        (self.site / "_next").symlink_to(self.root)
        with self.assertRaises(Invalid):
            snapshot(self.site, target)
        self.assertFalse(target.exists())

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

    def test_disabled_lending_and_owner_scoped_order_reconciliation(self):
        self.server.sessions = Sessions()
        headers = {"Origin": ORIGIN, "Authorization": "Bearer good"}
        self.assertIsNone(
            json.loads(self.request("GET", "/api/v1/capabilities", headers)[2])[
                "lending"
            ]
        )
        self.assertEqual(self.request("GET", "/api/v1/lending/state", headers)[0], 404)
        engine = self.server.engine
        engine.lock = threading.Lock()
        engine.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(engine.conn.close)
        engine.conn.execute("CREATE TABLE requests(owner TEXT,id TEXT,result INTEGER)")
        engine.conn.executemany(
            "INSERT INTO requests VALUES(?,?,?)",
            [
                ("another-owner", "hidden-order", 42),
                (self.server.sessions.owner("good"), "matching-order", 17),
            ],
        )
        path = "/api/v1/orders/"
        self.assertEqual(
            self.request("GET", path + "matching-order", {"Origin": ORIGIN})[0], 401
        )
        for key, expected in [("hidden-order", None), ("matching-order", 17)]:
            status, _, body = self.request("GET", path + key, headers)
            self.assertEqual(status, 200)
            self.assertEqual(
                json.loads(body),
                {"found": expected is not None, "submittedId": expected},
            )

    def test_lp_pool_is_public_but_positions_and_actions_require_a_wallet(self):
        self.server.sessions = Sessions()
        origin = {"Origin": ORIGIN}
        path = "/api/v1/"
        self.assertEqual(
            json.loads(self.request("GET", path + "clmm/pool", origin)[2])["feeRate"],
            500,
        )
        self.assertEqual(self.request("GET", path + "clmm/liquidity", origin)[0], 404)

        class Liquidity(Lending):
            def capabilities(self):
                return {"profile": "ranvier-liquidity-v1", "enabled": True}

            def pool_info(self):
                return {"feeRate": 3000}

        self.server.liquidity = Liquidity()
        self.assertTrue(
            json.loads(self.request("GET", path + "capabilities", origin)[2])[
                "liquidity"
            ]["enabled"]
        )
        self.assertEqual(
            json.loads(self.request("GET", path + "clmm/liquidity", origin)[2]),
            {"feeRate": 3000},
        )
        for route in ("state", "prepare", "actions", "receipts/1"):
            method = "POST" if route in ("prepare", "actions") else "GET"
            payload = json.dumps({"op": "add"}) if method == "POST" else None
            self.assertEqual(
                self.request(method, path + "liquidity/" + route, origin, payload)[0],
                401,
            )
            headers = {
                **origin,
                "Authorization": "Bearer good",
                "Content-Type": "application/json",
                "Idempotency-Key": "lp-test",
            }
            self.assertEqual(
                self.request(method, path + "liquidity/" + route, headers, payload)[0],
                200,
            )
        owner = Sessions().owner("good")
        self.assertEqual(
            self.server.liquidity.calls,
            [
                ("state", owner),
                ("prepare", owner, {"op": "add"}),
                ("execute", owner, {"op": "add"}, "lp-test"),
                ("receipt", owner, 1),
            ],
        )

    def test_lending_routes_are_authenticated_and_capabilities_are_public(self):
        lending = Lending()
        self.server.lending = lending
        self.server.sessions = Sessions()
        headers = {
            "Origin": ORIGIN,
            "Authorization": "Bearer good",
            "Content-Type": "application/json",
        }
        status, _, body = self.request(
            "GET", "/api/v1/capabilities", {"Origin": ORIGIN}
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            json.loads(body)["lending"]["profile"], "ranvier-native-lending-v1"
        )
        self.assertEqual(
            self.request("GET", "/api/v1/lending/state", {"Origin": ORIGIN})[0], 401
        )
        status, _, body = self.request("GET", "/api/v1/lending/state", headers)
        self.assertEqual(status, 200)
        self.assertEqual(
            json.loads(body)["evmOwner"], "0x1111111111111111111111111111111111111111"
        )
        payload = json.dumps({"op": "create"})
        status, _, body = self.request(
            "POST", "/api/v1/lending/prepare", headers, payload
        )
        self.assertEqual(status, 200)
        self.assertEqual(
            json.loads(body)["typedData"]["message"]["owner"],
            "0x1111111111111111111111111111111111111111",
        )
        action_headers = {**headers, "Idempotency-Key": "route-test"}
        status, _, body = self.request(
            "POST", "/api/v1/lending/actions", action_headers, payload
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["events"][0]["id"], 1)
        status, _, body = self.request("GET", "/api/v1/lending/receipts/1", headers)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["id"], 1)
        self.assertEqual(
            lending.calls[-1],
            ("receipt", "0x1111111111111111111111111111111111111111", 1),
        )


if __name__ == "__main__":
    unittest.main()
