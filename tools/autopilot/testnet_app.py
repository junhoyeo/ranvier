# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Serve a disposable, credit-only Native Market behind one HTTPS app origin.

This is intentionally a loopback backend for an HTTPS reverse proxy.  It has no
public RPC, escrow, relay, or production assets. Anvil holds a test-only record.
"""

import argparse
import base64
from collections import deque
import hashlib
from html.parser import HTMLParser
import os
import re
from pathlib import Path
import signal
import stat
import threading
from urllib.parse import urlsplit

from engine import ROOT, Invalid, require
from server import API, BASE, GatewayServer, paired_origin
from sessions import Sessions

APP_META = '<meta name="ranvier-test-market" content="self" />'
MIME_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json",
    ".svg": "image/svg+xml",
    ".wasm": "application/wasm",
    ".webp": "image/webp",
    ".woff2": "font/woff2",
}
PUBLIC_ASSETS = {
    "/assets/ranvier.svg",
    "/assets/ranvier-ink.svg",
    "/assets/fonts/Geist.woff2",
    "/assets/logos/btc.webp",
    "/assets/logos/usdc.webp",
}
NEXT_TYPES = {".js", ".css", ".woff2"}


def _inside(path, directory):
    try:
        path.relative_to(directory)
        return True
    except ValueError:
        return False


def validate_data_dir(value, *, site):
    """Require a new private directory outside source and the public site."""
    raw = Path(value)
    require(raw.is_absolute(), "--data must be an absolute private directory")
    data = raw.resolve(strict=False)
    root, public = ROOT.resolve(), site.resolve()
    require(not _inside(data, root), "--data must be outside the repository")
    require(not _inside(data, public), "--data must be outside --site")
    if data.exists():
        require(
            data.is_dir() and not data.is_symlink(), "--data must be a normal directory"
        )
        require(
            not (stat.S_IMODE(data.stat().st_mode) & 0o077),
            "--data must be private (0700)",
        )
        require(not any(data.iterdir()), "--data must be fresh and empty")
    return data


def public_files(site):
    """Return exactly the regular compiled app files that may be served."""
    site = Path(site)
    require(
        site.is_absolute() and site.is_dir() and not site.is_symlink(),
        "--site must be an absolute directory",
    )
    root = site.resolve()
    app = root / "app"
    index = app / "index.html"
    require(
        app.is_dir() and not app.is_symlink(), "--site needs a compiled app/index.html"
    )
    require(
        index.is_file() and not index.is_symlink(),
        "--site needs a regular app/index.html",
    )
    files = {"/app/index.html": index}
    for directory, types in (
        (app, MIME_TYPES.keys() - {".html"}),
        (root / "_next/static", NEXT_TYPES),
    ):
        require(
            not directory.parent.is_symlink() and not directory.is_symlink(),
            "Compiled app directories cannot be symlinks",
        )
        for path in directory.rglob("*"):
            require(not path.is_symlink(), "Compiled app files cannot contain symlinks")
            relative = path.relative_to(root)
            if not path.is_file() or any(
                part.startswith(".") for part in relative.parts
            ):
                continue
            if path.suffix.lower() not in types:
                continue
            resolved = path.resolve()
            require(
                _inside(resolved, directory), "Compiled app files cannot escape --site"
            )
            files["/" + relative.as_posix()] = resolved
    for route in PUBLIC_ASSETS:
        path = root / route.lstrip("/")
        parents = tuple(path.relative_to(root).parents)
        if any((root / parent).is_symlink() for parent in parents) or path.is_symlink():
            raise Invalid("Public assets cannot contain symlinks")
        if path.is_file() and _inside(path.resolve(), root):
            files[route] = path.resolve()
    return files


class _InlineScripts(HTMLParser):
    """Pin each script's raw text, including whitespace and escaped Next data."""

    def __init__(self):
        super().__init__()
        self.script = None
        self.hashes = set()

    def handle_starttag(self, tag, attrs):
        if tag == "script" and "src" not in dict(attrs):
            self.script = []

    def handle_data(self, data):
        if self.script is not None:
            self.script.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self.script is not None:
            if self.script:
                digest = hashlib.sha256("".join(self.script).encode("utf-8")).digest()
                self.hashes.add(f"'sha256-{base64.b64encode(digest).decode('ascii')}'")
            self.script = None


def _dashboard(path):
    """Prepare the trusted export and its CSP together, once per market."""
    source = path.read_text(encoding="utf-8")
    require(
        source.count(APP_META) <= 1 and "<head>" in source and "</head>" in source,
        "Invalid app HTML",
    )
    if APP_META not in source:
        # A cached async Next chunk can execute before the end of the head.
        source = source.replace("<head>", "<head>" + APP_META, 1)
    scripts = _InlineScripts()
    scripts.feed(source)
    scripts.close()
    return source.encode("utf-8"), sorted(scripts.hashes)


class TestMarketAPI(API):
    """One-origin API plus a deliberately tiny static-file surface."""

    def _plain(self, status, message):
        data = message.encode("utf-8")
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _secure_headers(self, is_html):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        sources = ["'self'", "'wasm-unsafe-eval'"]
        if is_html:
            sources.extend(self.server.script_hashes)
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
            f"connect-src 'self'; img-src 'self' data:; script-src {' '.join(sources)}; "
            "style-src 'self'; style-src-attr 'unsafe-inline'; font-src 'self'; worker-src 'self'",
        )

    def _static(self, parsed):
        if self.command != "GET":
            return self._plain(405, "Method not allowed")
        route = (
            "/app/index.html" if parsed.path in ("/", "/app", "/app/") else parsed.path
        )
        path = self.server.public_files.get(route)
        if path is None:
            return self._plain(404, "Not found")
        is_html = route == "/app/index.html"
        if is_html:
            contents = self.server.dashboard
        else:
            try:
                if not stat.S_ISREG(path.lstat().st_mode) or path.resolve() != path:
                    raise OSError("unsafe static file")
                contents = path.read_bytes()
            except OSError:
                return self._plain(404, "Not found")
        self.send_response(200)
        self._secure_headers(is_html)
        self.send_header(
            "Cache-Control", "no-store" if is_html else "public, max-age=300"
        )
        self.send_header("Content-Type", MIME_TYPES[path.suffix.lower()])
        self.send_header("Content-Length", str(len(contents)))
        self.end_headers()
        self.wfile.write(contents)

    def wallet_request(self, target):
        if target == "capabilities" and self.command == "GET":
            return self.send_json(
                200,
                {
                    "profile": "ranvier-test-market-v1",
                    "clmm": {
                        "pair": ["tUSDC", "tBTC"],
                        "feePpm": 500,
                        "action": "exactIn",
                    },
                    "liquidity": self.server.liquidity.capabilities()
                    if self.server.liquidity
                    else None,
                    "lending": self.server.lending.capabilities()
                    if self.server.lending
                    else None,
                },
            )
        # Reading the two anonymized pool snapshots does not consume a wallet slot.
        if self.command == "GET" and target == "clmm/pool":
            return self.send_json(200, self.server.engine.pool_info())
        if self.command == "GET" and target == "clmm/liquidity":
            if not self.server.liquidity:
                return self.send_json(
                    404, {"error": "Liquidity is not enabled on this market"}
                )
            return self.send_json(200, self.server.liquidity.pool_info())
        if target.startswith(("lending/", "liquidity/", "orders/")):
            return self.product_request(target)
        if self.command == "POST" and target in ("session/challenge", "session/login"):
            if not self.server.sign_in_limiter.allow():
                return self.send_json(429, {"error": "Try signing in again shortly"})
        elif self.command == "POST" and target in {
            "quotes",
            "actions",
            "deposits",
            "mandates",
            "withdrawals",
            "agent",
        }:
            authorization = self.headers.get("Authorization", "")
            token = authorization[7:] if authorization.startswith("Bearer ") else ""
            try:
                owner = self.server.sessions.owner(token)
            except Invalid:
                pass
            else:
                if not self.server.market_limiter.allow(owner):
                    return self.send_json(
                        429, {"error": "Slow down and refresh your market state"}
                    )
        return super().wallet_request(target)

    def product_request(self, target):
        auth = self.headers.get("Authorization", "")
        try:
            owner = self.server.sessions.owner(
                auth.removeprefix("Bearer ") if auth.startswith("Bearer ") else ""
            )
        except Invalid:
            return self.send_json(401, {"error": "Sign in with your wallet"})
        if self.command == "GET" and (
            match := re.fullmatch(r"orders/([a-zA-Z0-9_-]{8,100})", target)
        ):
            market = self.server.engine
            with market.lock:
                order = market.conn.execute(
                    "SELECT result FROM requests WHERE owner=? AND id=?",
                    (owner, match[1]),
                ).fetchone()
            return self.send_json(
                200,
                {
                    "found": order is not None,
                    "submittedId": order[0] if order else None,
                },
            )
        product, _, route = target.partition("/")
        service = {
            "lending": self.server.lending,
            "liquidity": self.server.liquidity,
        }.get(product)
        if service is None:
            return self.send_json(
                404, {"error": "Product is not enabled on this market"}
            )
        # A login alone does not allocate a vault. Apply the same admission and
        # capacity limit as Native Market, including for direct API clients.
        self.server.engine.engine_for(owner).state()
        if self.command == "GET":
            if route == "state":
                return self.send_json(200, service.state(owner))
            match = re.fullmatch(r"receipts/([1-9][0-9]{0,14})", route)
            if match:
                return self.send_json(200, service.receipt(owner, int(match[1])))
        if self.command == "POST" and route in {"prepare", "actions"}:
            if not self.server.market_limiter.allow(owner):
                return self.send_json(
                    429, {"error": "Slow down and refresh your vault"}
                )
            body = self.body()
            if route == "prepare":
                return self.send_json(200, service.prepare(owner, body))
            return self.send_json(
                200, service.execute(owner, body, self.headers.get("Idempotency-Key"))
            )
        return self.send_json(404, {"error": "Unknown route"})

    def dispatch(self):
        self.connection.settimeout(12)
        port = self.server.server_port
        if self.headers.get("Host") not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            return self.send_json(403, {"error": "Loopback only"})
        parsed = urlsplit(self.path)
        if not parsed.path.startswith(BASE):
            return self._static(parsed)
        if parsed.query or parsed.fragment:
            return self.send_json(404, {"error": "Unknown route"})
        origin = self.headers.get("Origin")
        if origin is not None and origin != self.server.sessions.origin:
            return self.send_json(
                403, {"error": "Origin not configured for this test market"}
            )
        if origin is None:
            if (
                self.command != "GET"
                or self.headers.get("Sec-Fetch-Site") != "same-origin"
            ):
                return self.send_json(401, {"error": "Use the configured wallet app"})
        if self.command == "OPTIONS":
            return self.reject_preflight()
        return self.wallet_request(parsed.path[len(BASE) :])


class WindowLimiter:
    """Small lock-protected bounds for expensive public requests."""

    def __init__(self, *, count, seconds, per_key=False, now=None):
        from time import monotonic

        self.count, self.seconds, self.now = count, seconds, now or monotonic
        self.per_key, self.events, self.lock = per_key, {}, threading.Lock()

    def allow(self, key="global"):
        with self.lock:
            current = self.now()
            bucket = self.events.setdefault(key if self.per_key else "global", deque())
            while bucket and bucket[0] <= current - self.seconds:
                bucket.popleft()
            if len(bucket) >= self.count:
                return False
            bucket.append(current)
            return True


def make_server(market, *, port, origin, site, lending=None, liquidity=None):
    """Construct a loopback-only test-credit gateway without starting it."""
    files = public_files(site)
    dashboard, script_hashes = _dashboard(files["/app/index.html"])
    server = GatewayServer(("127.0.0.1", port), TestMarketAPI)
    server.engine = market
    server.lending = lending
    server.liquidity = liquidity
    server.sessions = Sessions(origin, origin)
    server.relay = None
    server.origins = {origin}
    server.pair_origin = None
    server.pair_token = None
    server.paired_only = False
    server.public_files = files
    server.dashboard = dashboard
    server.script_hashes = script_hashes
    server.sign_in_limiter = WindowLimiter(count=20, seconds=60)
    server.market_limiter = WindowLimiter(count=30, seconds=60, per_key=True)
    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data",
        type=Path,
        required=True,
        help="Fresh absolute private directory outside this repo",
    )
    parser.add_argument(
        "--site",
        type=Path,
        required=True,
        help="Absolute website export directory (out/, or public/ for legacy builds)",
    )
    parser.add_argument(
        "--origin", type=paired_origin, required=True, help="Exact public HTTPS origin"
    )
    parser.add_argument(
        "--port",
        type=int,
        required=True,
        help="Loopback port for the HTTPS reverse proxy",
    )
    parser.add_argument(
        "--chain-port",
        type=int,
        required=True,
        help="Host-only Anvil port on 127.0.0.1",
    )
    parser.add_argument("--capacity", type=int, default=12)
    parser.add_argument(
        "--lending",
        action="store_true",
        help="Enable the isolated Aave Move test vaults",
    )
    parser.add_argument(
        "--liquidity",
        action="store_true",
        help="Enable the separate 0.30%% Move LP market",
    )
    args = parser.parse_args()
    if args.chain_port == args.port or not all(
        1024 <= p <= 65535 for p in (args.port, args.chain_port)
    ):
        parser.error("Use separate unprivileged app and chain ports")
    if not 1 <= args.capacity <= 15:
        parser.error("--capacity must be 1..15")
    os.umask(0o077)
    from testnet_chain import LocalChainMarket

    site = args.site.resolve()
    data = validate_data_dir(args.data, site=site)
    market = LocalChainMarket(data, port=args.chain_port, capacity=args.capacity)
    stopping = threading.Event()
    scheduler = threading.Thread(target=market.schedule, args=(stopping,), daemon=True)

    def shutdown(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, shutdown)
    server = lending = liquidity = None
    try:
        if args.lending:
            from lending_service import LendingService

            lending = LendingService(
                data / "lending",
                ROOT / "crates/ranvier-aptos-executor/target/debug/examples/lending",
                ROOT / "target/native-lending-packages",
                args.origin,
            )
            lending.prewarm()
        if args.liquidity:
            from liquidity_service import LiquidityService

            liquidity = LiquidityService(
                data / "liquidity",
                ROOT / "crates/ranvier-aptos-executor/target/debug/examples/liquidity",
                ROOT / "target/native-liquidity-packages",
                args.origin,
            )
            liquidity.prewarm()
        server = make_server(
            market,
            port=args.port,
            origin=args.origin,
            site=site,
            lending=lending,
            liquidity=liquidity,
        )
        scheduler.start()
        print(
            f"Test-credit Native Market: {args.origin}/app/?wallet&native", flush=True
        )
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stopping.set()
        if server is not None:
            server.server_close()
        if scheduler.is_alive():
            scheduler.join()
        if liquidity is not None:
            liquidity.close()
        if lending is not None:
            lending.close()
        market.close()


if __name__ == "__main__":
    main()
