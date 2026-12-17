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

    def dispatch(self):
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
        if self.server.pair_token and (origin == self.server.pair_origin or origin is None):
            if not self.valid_pair_auth():
                return self.send_json(401, {"error": "Paired runtime authorization required"})
        target = parsed.path[len(BASE) :]
        engine = self.server.engine
        if self.command == "GET":
            if target == "state":
                return self.send_json(200, engine.state())
            match = re.fullmatch(r"receipts/([1-9][0-9]{0,14})", target)
            if match:
                return self.send_json(200, engine.receipt(int(match[1])))
        if self.command == "POST" and target in ("mandates/prepare", "mandates", "actions", "agent"):
            require(self.headers.get_content_type() == "application/json", "Send JSON")
            length = self.headers.get("Content-Length", "")
            require(length.isdigit() and 0 < int(length) <= 16384, "Invalid body length")
            body = json.loads(self.rfile.read(int(length)))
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


def serve(engine, port, origins, pair_origin=None, token=None, paired_only=False):
    server = ThreadingHTTPServer(("127.0.0.1", port), API)
    server.engine = engine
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
    parser.add_argument("--pair-origin", type=paired_origin, help="Exact trusted HTTPS app origin")
    parser.add_argument("--pair-file", type=Path, help="Local file containing the paired runtime secret")
    parser.add_argument(
        "--paired-only",
        action="store_true",
        help="Reject local browser origins; require the paired HTTPS app and bearer secret",
    )
    args = parser.parse_args()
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

        reserve = Reserve(args.data.resolve(), args.reserve_rpc, args.runner, args.elf)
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
