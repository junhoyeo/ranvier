#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Loopback-only Autopilot API and recurring test-asset agent."""

import argparse
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import re
import secrets
import stat
import threading
from urllib.parse import urlsplit

from engine import ARTIFACTS, NATIVE, Engine, Invalid, require

BASE = "/api/v1/"
ORIGINS = {"http://127.0.0.1:4321", "http://localhost:4321"}
TOKEN = re.compile(r"[a-f0-9]{64}")
ALLOWED_HEADERS = {"authorization", "content-type", "idempotency-key"}


def paired_origin(value):
    """Validate one canonical HTTPS origin; pairing is deliberately never wildcarded."""
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as error:
        raise argparse.ArgumentTypeError("--pair-origin must be an HTTPS origin") from error
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        raise argparse.ArgumentTypeError(
            "--pair-origin must be an exact HTTPS origin without credentials, path, query, or fragment"
        )
    canonical = f"https://{parsed.hostname.lower()}"
    if port is not None:
        canonical += f":{port}"
    if value != canonical:
        raise argparse.ArgumentTypeError("--pair-origin must use a canonical lowercase HTTPS origin")
    return canonical


def app_origin(value):
    if re.fullmatch(r"http://(127\.0\.0\.1|localhost):[1-9][0-9]{0,4}", value):
        if int(value.rsplit(":", 1)[1]) <= 65535:
            return value
    return paired_origin(value)


def pair_token(path):
    """Load a local pairing secret, creating it atomically without ever printing it."""
    path = Path(path)
    try:
        token = path.read_text(encoding="ascii")
    except FileNotFoundError:
        path.parent.mkdir(parents=True, exist_ok=True)
        created = secrets.token_hex(32)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            token = path.read_text(encoding="ascii")
        else:
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                handle.write(created)
                handle.flush()
                os.fsync(handle.fileno())
            token = created
    if not TOKEN.fullmatch(token):
        raise ValueError("Pair file must contain exactly 64 lowercase hexadecimal characters")
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise ValueError("Pair file permissions must not allow group or other access")
    return token


class GatewayServer(ThreadingHTTPServer):
    """Bound client work even when a native trade or a wallet check takes time."""

    daemon_threads = False
    request_queue_size = 32

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(32)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        request.settimeout(12)
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class API(BaseHTTPRequestHandler):
    def log_message(self, _format, *args):
        """Do not log paths: callers must never put pairing credentials in a URL."""

    def send_json(self, status, body):
        data = json.dumps(body, separators=(",", ":"), allow_nan=False).encode()
        self.send_response(status)
        origin = self.headers.get("Origin")
        if origin in self.server.origins:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, Idempotency-Key")
            if (
                origin == self.server.pair_origin
                and self.headers.get("Access-Control-Request-Private-Network", "").lower() == "true"
            ):
                self.send_header("Access-Control-Allow-Private-Network", "true")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def reject_preflight(self):
        requested = self.headers.get("Access-Control-Request-Headers", "")
        headers = {item.strip().lower() for item in requested.split(",") if item.strip()}
        if self.headers.get("Access-Control-Request-Method") not in {"GET", "POST"} or not headers.issubset(
            ALLOWED_HEADERS
        ):
            return self.send_json(400, {"error": "Invalid CORS preflight"})
        return self.send_json(200, {})

    def valid_pair_auth(self):
        authorization = self.headers.get("Authorization", "")
        prefix = "Bearer "
        candidate = authorization[len(prefix) :] if authorization.startswith(prefix) else ""
        return bool(TOKEN.fullmatch(candidate)) and hmac.compare_digest(candidate, self.server.pair_token)

    def read_body(self):
        if self.command != "POST":
            return b""
        require(self.headers.get_content_type() == "application/json", "Send JSON")
        require(
            not self.headers.get("Transfer-Encoding")
            and len(self.headers.get_all("Content-Length", [])) == 1,
            "Expected one content length",
        )
        length = self.headers.get("Content-Length", "")
        require(length.isdigit() and 0 < int(length) <= 16384, "Invalid body length")
        body = self.rfile.read(int(length))
        require(len(body) == int(length), "Incomplete body")
        return body

    def body(self):
        value = json.loads(self.relay_body if self.server.relay else self.read_body())
        require(isinstance(value, dict), "Expected a JSON object")
        return value

    def wallet_request(self, target):
        sessions, fleet = self.server.sessions, self.server.engine
        if self.command == "POST" and target in ("session/challenge", "session/login"):
            body = self.body()
            if target == "session/challenge":
                require(set(body) == {"owner"}, "Invalid sign-in challenge")
                return self.send_json(200, sessions.challenge(body["owner"]))
            require(set(body) == {"owner", "nonce", "signature"}, "Invalid sign-in request")
            login = sessions.authenticate(**body)
            if not fleet.permitted(login["owner"]):
                sessions.logout(login["token"])
                return self.send_json(403, {"error": "This wallet is not enabled on this engine"})
            return self.send_json(200, login)
        authorization = self.headers.get("Authorization", "")
        token = authorization[7:] if authorization.startswith("Bearer ") else ""
        try:
            owner = sessions.owner(token)
        except Invalid:
            return self.send_json(401, {"error": "Sign in with your wallet"})
        if self.command == "POST" and target == "session/logout":
            require(self.body() == {}, "Invalid logout request")
            sessions.logout(token)
            return self.send_json(200, {"ok": True})
        if self.command == "GET":
            if target == "state":
                return self.send_json(200, fleet.engine_for(owner).state())
            match = re.fullmatch(r"receipts/([1-9][0-9]{0,14})(/chain)?", target)
            if match:
                engine = fleet.engine_for(owner)
                get = engine.chain_evidence if match[2] else engine.receipt
                return self.send_json(200, get(int(match[1])))
        if self.command == "POST" and target in (
            "mandates/prepare",
            "mandates",
            "quotes",
            "actions",
            "agent",
            *getattr(fleet, "extra_routes", ()),
        ):
            result = fleet.post(owner, target, self.body(), self.headers.get("Idempotency-Key"))
            return self.send_json(200, result)
        return self.send_json(404, {"error": "Unknown route"})

    def dispatch(self):
        self.connection.settimeout(12)
        port = self.server.server_port
        if self.headers.get("Host") not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            return self.send_json(403, {"error": "Loopback only"})
        origin = self.headers.get("Origin")
        if origin is not None and origin not in self.server.origins:
            return self.send_json(403, {"error": "Origin not configured for this local runtime"})
        parsed = urlsplit(self.path)
        if parsed.query or parsed.fragment or not parsed.path.startswith(BASE):
            return self.send_json(404, {"error": "Unknown route"})
        if self.command == "OPTIONS":
            return self.reject_preflight()
        if self.server.sessions is not None:
            if origin != self.server.sessions.origin:
                return self.send_json(401, {"error": "Use the configured wallet app"})
            if self.server.relay:
                signature = self.headers.get("X-Ranvier-Relay", "")
                if not signature or any(
                    len(self.headers.get_all(k, [])) > 1
                    for k in ("X-Ranvier-Relay", "Origin", "Authorization", "Idempotency-Key")
                ):
                    return self.send_json(401, {"error": "Use the hosted wallet app"})
                self.relay_body = self.read_body()
                if not self.server.relay.accept(
                    self.command,
                    parsed.path,
                    origin,
                    self.headers.get("Authorization", ""),
                    self.headers.get("Idempotency-Key", ""),
                    self.relay_body,
                    signature,
                ):
                    return self.send_json(401, {"error": "Hosted request rejected"})
            return self.wallet_request(parsed.path[len(BASE) :])
        if self.server.pair_token and (origin == self.server.pair_origin or origin is None):
            if not self.valid_pair_auth():
                return self.send_json(401, {"error": "Paired runtime authorization required"})
        target = parsed.path[len(BASE) :]
        engine = self.server.engine
        if self.command == "GET":
            if target == "state":
                return self.send_json(200, engine.state())
            match = re.fullmatch(r"receipts/([1-9][0-9]{0,14})(/chain)?", target)
            if match:
                get = engine.chain_evidence if match[2] else engine.receipt
                return self.send_json(200, get(int(match[1])))
        if self.command == "POST" and target in (
            "mandates/prepare",
            "mandates",
            "quotes",
            "actions",
            "agent",
        ):
            body = self.body()
            result = engine.post(target, body, self.headers.get("Idempotency-Key"))
            return self.send_json(200, result)
        return self.send_json(404, {"error": "Unknown route"})

    def handle_api(self):
        try:
            self.dispatch()
        except Invalid as error:
            self.send_json(400, {"error": str(error)})
        except (ValueError, UnicodeError):
            self.send_json(400, {"error": "Invalid JSON"})
        except (ConnectionError, TimeoutError):
            self.close_connection = True
        except Exception:
            logging.exception("Native execution failed")
            self.send_json(
                503, {"error": "Execution unavailable. Check the local runtime log and refresh state."}
            )

    do_GET = do_POST = do_OPTIONS = handle_api


def serve(
    engine, port, origins, pair_origin=None, token=None, paired_only=False, *, sessions=None, relay=None
):
    require(relay is None or sessions is not None, "A relay requires wallet sessions")
    server = GatewayServer(("127.0.0.1", port), API)
    server.engine = engine
    server.sessions = sessions
    server.relay = relay
    server.origins = set(origins)
    server.pair_origin = pair_origin
    server.pair_token = token
    server.paired_only = paired_only
    return server


def schedule(engine, stopping):
    while not stopping.wait(1):
        try:
            engine.tick()
            engine.flush()
        except Exception:
            logging.exception("Scheduler stopped")
            engine.pause_on_failure()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--binary", type=Path, default=NATIVE)
    parser.add_argument("--packages", type=Path, default=ARTIFACTS)
    parser.add_argument("--port", type=int, default=29813)
    parser.add_argument("--reserve-rpc", help="Opt into a prefunded 31337 token reserve on a new lab")
    parser.add_argument("--runner", type=Path)
    parser.add_argument("--elf", type=Path)
    parser.add_argument("--origin", help="Exact trusted local website origin")
    parser.add_argument(
        "--relay-file", type=Path, help="Require a signed preview relay for every wallet API request"
    )
    parser.add_argument("--wallet-origin", type=app_origin, help="App origin for isolated wallet sessions")
    parser.add_argument("--audience", type=app_origin, help="Externally visible wallet API origin")
    parser.add_argument("--capacity", type=int, default=8)
    parser.add_argument("--allow-wallet", action="append", default=[])
    parser.add_argument("--pair-origin", type=paired_origin, help="Exact trusted HTTPS app origin")
    parser.add_argument("--pair-file", type=Path, help="Local file containing the paired runtime secret")
    parser.add_argument(
        "--paired-only",
        action="store_true",
        help="Reject local browser origins; require the paired HTTPS app and bearer secret",
    )
    args = parser.parse_args()
    if args.wallet_origin:
        if args.pair_origin or args.pair_file or args.paired_only or args.origin:
            parser.error("Wallet sessions use a separate data directory and cannot use pair mode")
        if args.reserve_rpc and (args.relay_file or args.audience):
            parser.error("Wallet-funded test reserves require a loopback gateway")
        if not args.audience:
            args.audience = f"http://127.0.0.1:{args.port}"
        if args.audience.startswith("http:") and args.audience != f"http://127.0.0.1:{args.port}":
            parser.error("Loopback session audience must match the engine port")
        if (args.data / "autopilot.sqlite").exists():
            parser.error("Use a separate data directory for wallet sessions")
        from fleet import VaultFleet
        from sessions import Sessions

        os.umask(0o077)
        factory = Engine
        if args.reserve_rpc:
            from reserve import funded_engine_factory

            factory = funded_engine_factory(args.reserve_rpc, args.runner, args.elf)
        fleet = VaultFleet(
            args.data,
            args.binary,
            args.packages,
            capacity=args.capacity,
            allowlist=args.allow_wallet,
            factory=factory,
        )
        sessions = Sessions(args.wallet_origin, args.audience)
        relay = None
        if args.relay_file:
            from relay import Relay

            if args.wallet_origin != args.audience or not args.audience.startswith("https://"):
                parser.error("Relay mode requires the same HTTPS wallet origin and audience")
            relay = Relay(pair_token(args.relay_file))
        stopping = threading.Event()
        try:
            with serve(
                fleet, args.port, {args.wallet_origin}, args.wallet_origin, sessions=sessions, relay=relay
            ) as server:
                thread = threading.Thread(target=fleet.schedule, args=(stopping,), daemon=True)
                thread.start()
                print(f"Wallet sign-in: {args.wallet_origin}/app/?wallet · API {args.audience}", flush=True)
                try:
                    server.serve_forever()
                except KeyboardInterrupt:
                    pass
                finally:
                    stopping.set()
                    thread.join()
        finally:
            fleet.close()
        return
    if args.relay_file or args.audience or args.allow_wallet or (args.data / "vaults").exists():
        parser.error("Use --wallet-origin for an isolated wallet gateway")
    if bool(args.pair_origin) != bool(args.pair_file):
        parser.error("--pair-origin and --pair-file must be supplied together")
    if args.paired_only and not args.pair_origin:
        parser.error("--paired-only requires --pair-origin and --pair-file")
    origins = ORIGINS
    if args.origin:
        parsed = urlsplit(args.origin)
        if (
            parsed.scheme != "http"
            or parsed.hostname not in {"127.0.0.1", "localhost"}
            or not parsed.port
            or args.origin != f"http://{parsed.hostname}:{parsed.port}"
        ):
            parser.error("--origin must be http://127.0.0.1:PORT or http://localhost:PORT")
        origins = {args.origin}
    token = None
    if args.pair_origin:
        try:
            token = pair_token(args.pair_file)
        except (OSError, ValueError) as error:
            parser.error(str(error))
        origins = {args.pair_origin} if args.paired_only else origins | {args.pair_origin}
    os.umask(0o077)
    reserve = None
    if args.reserve_rpc:
        from reserve import Reserve

        reserve = Reserve(args.data.resolve(), args.reserve_rpc, args.runner, args.elf, binary=args.binary)
    engine = Engine(args.data, args.binary, args.packages, reserve=reserve)
    if reserve:
        reserve.state(engine._head(), provision=True)
    stopping = threading.Event()
    with serve(engine, args.port, origins, args.pair_origin, token, args.paired_only) as server:
        thread = threading.Thread(target=schedule, args=(engine, stopping), daemon=True)
        thread.start()
        for origin in sorted(origins):
            if origin == args.pair_origin:
                print(f"Open {origin}/app/?connect", flush=True)
            else:
                print(f"Open {origin}/app/?runtime=http://127.0.0.1:{server.server_port}", flush=True)
        if args.pair_origin:
            print(f"Pairing secret file: {args.pair_file}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stopping.set()
            thread.join()
            engine.conn.close()


if __name__ == "__main__":
    main()
