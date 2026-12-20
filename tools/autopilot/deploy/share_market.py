#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run a disposable Native Market with test credits and a temporary HTTPS URL."""

import argparse
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time

from preview import TUNNEL, command, private_directory, wait_for_url
from stack import ROOT, api_ready, free_port, rpc_ready, stop, wait_ready
from testnet_app import PUBLIC_ASSETS, public_files


def snapshot(site, public, lending=False, liquidity=False):
    """Copy only gateway-visible files from a Next export or legacy build."""
    files = public_files(site)
    if "/app/sheets.css" not in files or not PUBLIC_ASSETS.issubset(files):
        raise RuntimeError("Build the test-market website first")
    if lending and "/app/lending.css" not in files:
        raise RuntimeError("Build the matching Lending dashboard before sharing")
    if liquidity and "/app/liquidity.css" not in files:
        raise RuntimeError("Build the matching liquidity dashboard before sharing")
    for route, path in files.items():
        target = public / route.lstrip("/")
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(path, target)


def run(site, port, rpc_port, state_root, hours, lending=False, liquidity=False):
    if liquidity and not all(
        p.is_file()
        for p in (
            ROOT / "crates/ranvier-aptos-executor/target/debug/examples/liquidity",
            ROOT / "tools/autopilot/liquidity_service.py",
        )
    ):
        raise RuntimeError(
            "Build the Move liquidity executor and dashboard before sharing"
        )
    if lending and not all(
        p.is_file()
        for p in (
            ROOT / "crates/ranvier-aptos-executor/target/debug/examples/lending",
            ROOT / "tools/autopilot/lending_service.py",
        )
    ):
        raise RuntimeError(
            "Build the Lending executor and matching dashboard before sharing"
        )
    if not (
        ROOT / "contracts/tao-proof/out/LocalTestMarket.sol/LocalTestMarket.json"
    ).is_file():
        raise RuntimeError("Build LocalTestMarket first")
    if port == rpc_port or not all(1024 <= n <= 65535 for n in (port, rpc_port)):
        raise RuntimeError(
            "Use separate app and private Anvil ports between 1024 and 65535"
        )
    free_port(port)
    free_port(rpc_port)
    if any(k.startswith("TUNNEL_") for k in os.environ):
        raise RuntimeError("Use a clean quick-tunnel environment")
    cloudflared, uv = command("cloudflared"), command("uv")
    session = private_directory(state_root)
    public = session / "public"
    snapshot(site, public, lending, liquidity)
    address = f"127.0.0.1:{port}"
    processes = []
    try:
        anvil = subprocess.Popen(
            [
                command("anvil"),
                "--silent",
                "--host",
                "127.0.0.1",
                "--port",
                str(rpc_port),
                "--chain-id",
                "31337",
                "--no-cors",
                "--state",
                session / "anvil.json",
                "--state-interval",
                "10",
                "--preserve-historical-states",
            ],
            stdout=subprocess.DEVNULL,
        )
        processes.append(anvil)
        wait_ready(anvil, lambda: rpc_ready(rpc_port), "Local Anvil")
        tunnel = subprocess.Popen(
            [
                cloudflared,
                "tunnel",
                "--no-autoupdate",
                "--url",
                "http://" + address,
                "--http-host-header",
                address,
                "--protocol",
                "http2",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        processes.append(tunnel)
        origin = wait_for_url(tunnel, TUNNEL, "test-market URL")
        app = subprocess.Popen(
            [
                uv,
                "run",
                "--offline",
                ROOT / "tools/autopilot/testnet_app.py",
                "--origin",
                origin,
                "--data",
                session / "ledger",
                "--site",
                public,
                "--port",
                str(port),
                "--chain-port",
                str(rpc_port),
                "--capacity",
                "15",
                *(["--lending"] if lending else []),
                *(["--liquidity"] if liquidity else []),
            ],
            cwd=ROOT,
        )
        processes.append(app)
        wait_ready(
            app,
            lambda: api_ready(port),
            "Test-credit app",
            timeout=200 if lending or liquidity else 20,
        )
        (session / "origin.txt").write_text(origin + "\n")
        deadline = time.monotonic() + hours * 3600
        print(f"Ready for up to {hours}h: {origin}/app/", flush=True)
        while time.monotonic() < deadline:
            if any(p.poll() is not None for p in processes):
                raise RuntimeError("Test-credit app or HTTPS connection has stopped")
            time.sleep(1)
    finally:
        stop(processes, timeout=15)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", type=Path, required=True)
    parser.add_argument(
        "--lending", action="store_true", help="Serve isolated Aave supply vaults"
    )
    parser.add_argument(
        "--liquidity",
        action="store_true",
        help="Serve the separate 0.30%% Move LP pool",
    )
    parser.add_argument("--port", type=int, default=39817)
    parser.add_argument("--chain-port", type=int, default=39818)
    parser.add_argument("--state-root", type=Path, required=True)
    parser.add_argument("--hours", type=int, choices=range(1, 25), default=12)
    args = parser.parse_args()
    os.umask(0o077)
    root = args.state_root.resolve()
    if root.is_relative_to(ROOT) or root.is_relative_to(args.site.resolve()):
        parser.error("State must be separate from the repository and the public site")

    def shutdown(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGHUP, shutdown)
    try:
        run(
            args.site.resolve(strict=True),
            args.port,
            args.chain_port,
            root,
            args.hours,
            args.lending,
            args.liquidity,
        )
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
