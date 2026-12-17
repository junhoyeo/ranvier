#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Loopback-only Autopilot API and recurring test-asset agent."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import re
import threading
from urllib.parse import urlsplit

from engine import ARTIFACTS, NATIVE, Engine, Invalid, require

BASE = "/api/v1/"
ORIGINS = {"http://127.0.0.1:4321", "http://localhost:4321"}


class API(BaseHTTPRequestHandler):
    def send_json(self, status, body):
        data = json.dumps(body, separators=(",", ":"), allow_nan=False).encode()
        self.send_response(status)
        origin = self.headers.get("Origin")
        if origin in self.server.origins:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Idempotency-Key")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def dispatch(self):
        port = self.server.server_port
        if self.headers.get("Host") not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            return self.send_json(403, {"error": "Loopback only"})
        origin = self.headers.get("Origin")
        if origin is not None and origin not in self.server.origins:
            return self.send_json(403, {"error": "Origin not configured for this local runtime"})
        if not self.path.startswith(BASE):
            return self.send_json(404, {"error": "Unknown route"})
        if self.command == "OPTIONS":
            return self.send_json(200, {})
        target = self.path[len(BASE) :]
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


def serve(engine, port, origins):
    server = ThreadingHTTPServer(("127.0.0.1", port), API)
    server.engine = engine
    server.origins = set(origins)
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
    parser.add_argument("--origin", help="Exact trusted local website origin")
    args = parser.parse_args()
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
    os.umask(0o077)
    engine = Engine(args.data, args.binary, args.packages)
    stopping = threading.Event()
    with serve(engine, args.port, origins) as server:
        thread = threading.Thread(target=schedule, args=(engine, stopping), daemon=True)
        thread.start()
        for origin in sorted(origins):
            print(f"Open {origin}/app/?runtime=http://127.0.0.1:{server.server_port}", flush=True)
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
