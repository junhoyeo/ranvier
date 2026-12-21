#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Launch one disposable, protected Vercel wallet preview from this local machine."""

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import http.client
import threading
import shutil
import signal
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from engine import ROOT, NATIVE, ARTIFACTS
from server import pair_token
from stack import api_ready, free_port, stop, wait_ready

PROJECT_ID = "prj_C835j8G0TbwHWaghMPS8JK7kNDHP"
DEPLOYMENT = re.compile(r"https://ranvier-network-[a-z0-9]+-junhoyeo\.vercel\.app")
TUNNEL = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com")


def linked_project(website):
    path = website / ".vercel/project.json"
    try:
        linked = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        raise RuntimeError("Expected a linked Ranvier website project") from error
    if linked.get("projectId") != PROJECT_ID:
        raise RuntimeError(
            "Refusing to deploy: linked Vercel project is not the pinned Ranvier preview project"
        )


def command(name):
    value = shutil.which(name)
    if not value:
        raise RuntimeError(f"Required command is unavailable: {name}")
    return value


def private_directory(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.stat().st_mode & 0o077:
        raise RuntimeError("Preview state directory must not permit group or other access")
    path = root / ("preview-" + str(int(time.time())) + "-" + secrets.token_hex(4))
    path.mkdir(mode=0o700)
    return path


def discard_logs(stream):
    while os.read(stream.fileno(), 65536):
        pass


def wait_for_url(process, expression, label, timeout=30):
    deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        buffer = ""
        while time.monotonic() < deadline and selector.select(max(0, deadline - time.monotonic())):
            chunk = os.read(process.stdout.fileno(), 4096)
            if not chunk:
                raise RuntimeError(f"{label} exited before returning a URL")
            buffer = buffer[-512:] + chunk.decode("utf-8", "ignore")
            found = expression.search(buffer)
            if found:
                # Drain logs for the lifetime of the tunnel, without retaining them.
                threading.Thread(target=discard_logs, args=(process.stdout,), daemon=True).start()
                return found.group(0)
    raise RuntimeError(f"Timed out waiting for {label}")


def deploy(vercel, website, relay_key, upstream):
    environment = os.environ.copy()
    environment.update(RANVIER_RELAY_KEY=relay_key, RANVIER_RELAY_UPSTREAM=upstream)
    process = subprocess.run(
        [
            vercel,
            "deploy",
            "--yes",
            "--env",
            "RANVIER_RELAY_KEY",
            "--env",
            "RANVIER_RELAY_UPSTREAM",
            "--build-env",
            "RANVIER_WALLET_RELAY=1",
        ],
        cwd=website,
        env=environment,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=180,
    )
    if process.returncode:
        raise RuntimeError("Vercel preview deployment failed")
    urls = DEPLOYMENT.findall(process.stdout)
    if len(urls) != 1 or urls[0] != process.stdout.strip():
        raise RuntimeError("Vercel preview did not return a canonical deployment URL")
    return urls[0]


def require_protection(origin):
    conn = http.client.HTTPSConnection(origin.removeprefix("https://"), timeout=12)
    try:
        conn.request("GET", "/app/")
        response = conn.getresponse()
        if response.status not in (401, 403) and not (
            response.status in (302, 303, 307)
            and response.getheader("Location", "").startswith("https://vercel.com/")
        ):
            raise RuntimeError("Deployment protection could not be confirmed; wallet engine was not started")
    finally:
        conn.close()


def check_session(vercel, website, origin):
    owner = "0x" + secrets.token_hex(20)
    reply = subprocess.run(
        [
            vercel,
            "curl",
            "/api/v1/session/challenge",
            "--deployment",
            origin,
            "--",
            "-fsS",
            "-H",
            "Origin: " + origin,
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            json.dumps({"owner": owner}),
        ],
        cwd=website,
        capture_output=True,
        timeout=40,
    )
    if not reply.returncode:
        try:
            signed = json.loads(reply.stdout)["typedData"]
            msg = signed["message"]
            if (
                signed["primaryType"] == "SignIn"
                and msg["owner"] == owner
                and msg["audience"] == msg["origin"] == origin
            ):
                return
        except (ValueError, KeyError, TypeError):
            pass
    raise RuntimeError("Wallet sign-in readiness probe failed")


def run(args):
    website = args.website.resolve(strict=True)
    linked_project(website)
    cloudflared, vercel = command("cloudflared"), command("vercel")
    if not 1 <= args.capacity <= 64 or not all(1024 <= p <= 65535 for p in (args.api_port, args.rpc_port)):
        raise RuntimeError("Use capacity 1–64 and ports 1024–65535")
    if any(name.startswith("TUNNEL_") for name in os.environ):
        raise RuntimeError("Run with a clean cloudflared environment")
    if args.api_port == args.rpc_port:
        raise RuntimeError("API and RPC ports must differ")
    free_port(args.api_port)
    free_port(args.rpc_port)
    for program in ("node", "anvil", "cast"):
        command(program)
    for path in (
        NATIVE,
        ARTIFACTS / "strategy",
        ROOT / "examples/typed-actions/node_modules/ethers",
        ROOT / "target/autopilot-policy/autopilot-policy",
        ROOT / "target/autopilot-policy/ranvier-autopilot-policy",
        ROOT / "contracts/tao-proof/out/SP1VerifierGroth16.sol/SP1Verifier.json",
        ROOT / "contracts/tao-proof/out/AutopilotReceipts.sol/AutopilotReceipts.json",
        ROOT / "contracts/tao-proof/out/AutopilotMarket.sol/AutopilotMarket.json",
        website / "api/gateway.js",
    ):
        if not path.exists():
            raise RuntimeError(f"Build prerequisite missing: {path}")
    if args.check:
        return
    data = private_directory(args.state_root)
    relay_file = data / "relay.key"
    relay_key = pair_token(relay_file)
    tunnel = stack = None
    try:
        tunnel = subprocess.Popen(
            [
                cloudflared,
                "tunnel",
                "--no-autoupdate",
                "--url",
                f"http://127.0.0.1:{args.api_port}",
                "--http-host-header",
                f"127.0.0.1:{args.api_port}",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        upstream = wait_for_url(tunnel, TUNNEL, "quick tunnel")
        origin = deploy(vercel, website, relay_key, upstream)
        require_protection(origin)
        stack = subprocess.Popen(
            [
                sys.executable,
                ROOT / "tools/autopilot/stack.py",
                "--data",
                data,
                "--api-port",
                str(args.api_port),
                "--rpc-port",
                str(args.rpc_port),
                "--wallet-origin",
                origin,
                "--audience",
                origin,
                "--relay-file",
                relay_file,
                "--capacity",
                str(args.capacity),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        wait_ready(stack, lambda: api_ready(args.api_port), "Wallet API")
        check_session(vercel, website, origin)
        print(f"Protected preview ready: {origin}/app/?wallet", flush=True)
        while stack.poll() is None and tunnel.poll() is None:
            time.sleep(0.5)
        raise RuntimeError("Preview tunnel or local stack stopped")
    except KeyboardInterrupt:
        return
    finally:
        stop([process for process in (stack, tunnel) if process is not None], timeout=22)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-root", type=Path, default=ROOT / "target/autopilot-relays")
    parser.add_argument("--website", type=Path, default=ROOT.parent / "ranvier-website")
    parser.add_argument("--api-port", type=int, default=29820)
    parser.add_argument("--rpc-port", type=int, default=18550)
    parser.add_argument("--capacity", type=int, default=8)
    parser.add_argument(
        "--check", action="store_true", help="Validate local prerequisites without network activity"
    )
    args = parser.parse_args()

    def shutdown(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, shutdown)
    try:
        run(args)
    except (OSError, RuntimeError, http.client.HTTPException, subprocess.SubprocessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
