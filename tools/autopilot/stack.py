#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Own a private loopback Autopilot lab stack (Anvil, API, and policy worker)."""

import argparse
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import time

from engine import ARTIFACTS, NATIVE, ROOT


def free_port(port):
    """Fail before starting anything when another service already owns a requested loopback port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", port))
        except OSError as error:
            raise RuntimeError(f"Port {port} is already in use") from error


def rpc_ready(port):
    payload = b'{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        connection.request("POST", "/", payload, {"Content-Type": "application/json"})
        response = connection.getresponse()
        body = json.loads(response.read())
        return response.status == 200 and body.get("result") == "0x7a69"
    except (ConnectionError, OSError, TimeoutError, ValueError):
        return False
    finally:
        connection.close()


def api_ready(port):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        connection.request("GET", "/api/v1/state")
        response = connection.getresponse()
        response.read()
        # A paired-only server correctly rejects this unauthenticated health probe.
        return response.status in (200, 401)
    except (ConnectionError, OSError, TimeoutError):
        return False
    finally:
        connection.close()


def wait_ready(process, predicate, label, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"{label} exited before becoming ready")
        if predicate():
            return
        time.sleep(0.1)
    raise RuntimeError(f"Timed out waiting for {label}")


def stop(processes, worker=None, timeout=8):
    """Stop owned children, first interrupting the worker group so its prover can clean up."""
    if worker is not None and worker.poll() is None:
        try:
            os.killpg(worker.pid, signal.SIGINT)
            worker.wait(timeout=min(timeout, 5))
        except ProcessLookupError:
            # Unit tests and older launchers may supply an owned worker outside its own session.
            worker.terminate()
            worker.wait(timeout=min(timeout, 5))
        except subprocess.TimeoutExpired:
            try:
                os.killpg(worker.pid, signal.SIGTERM)
                worker.wait(timeout=2)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                try:
                    os.killpg(worker.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                worker.wait()
    live = [process for process in processes if process is not worker and process.poll() is None]
    for process in reversed(live):
        process.terminate()
    deadline = time.monotonic() + timeout
    for process in reversed(live):
        remaining = max(0, deadline - time.monotonic())
        try:
            process.wait(remaining)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def commands(args):
    rpc = f"http://127.0.0.1:{args.rpc_port}"
    anvil = shutil.which("anvil")
    if not anvil:
        raise RuntimeError("Anvil is required on PATH")
    state = args.data / "anvil-state.json"
    anvil_command = [
        anvil,
        "--host",
        "127.0.0.1",
        "--port",
        str(args.rpc_port),
        "--chain-id",
        "31337",
        "--state",
        str(state),
        "--state-interval",
        "1",
        "--no-cors",
        "--quiet",
    ]
    server_command = [
        sys.executable,
        ROOT / "tools/autopilot/server.py",
        "--data",
        args.data,
        "--binary",
        args.binary,
        "--packages",
        args.packages,
        "--port",
        str(args.api_port),
    ]
    if args.wallet_origin:
        server_command += ["--wallet-origin", args.wallet_origin, "--capacity", str(args.capacity)]
        if args.relay_file:
            server_command += ["--relay-file", args.relay_file]
        if args.audience:
            server_command += ["--audience", args.audience]
        for owner in args.allow_wallet:
            server_command += ["--allow-wallet", owner]
    if args.reserve:
        server_command += ["--reserve-rpc", rpc]
        if args.runner:
            server_command += ["--runner", args.runner]
        if args.elf:
            server_command += ["--elf", args.elf]
    if args.origin:
        server_command += ["--origin", args.origin]
    if args.pair_origin:
        server_command += ["--pair-origin", args.pair_origin, "--pair-file", args.pair_file]
    if args.paired_only:
        server_command.append("--paired-only")
    worker_command = [
        sys.executable,
        ROOT / "tools/autopilot" / ("fleet_worker.py" if args.wallet_origin else "policy.py"),
        "--data",
        args.data,
        "--binary",
        args.binary,
        "--rpc",
        rpc,
    ]
    if args.runner:
        worker_command += ["--runner", args.runner]
    if args.elf:
        worker_command += ["--elf", args.elf]
    if args.execution:
        worker_command.append("--execution")
    return anvil_command, server_command, worker_command


def run(args):
    if bool(args.pair_origin) != bool(args.pair_file):
        raise RuntimeError("--pair-origin and --pair-file must be supplied together")
    if args.paired_only and not args.pair_origin:
        raise RuntimeError("--paired-only requires --pair-origin and --pair-file")
    if args.api_port == args.rpc_port:
        raise RuntimeError("API and RPC ports must differ")
    free_port(args.api_port)
    free_port(args.rpc_port)
    args.data.mkdir(mode=0o700, parents=True, exist_ok=True)
    processes = []
    worker = None
    try:
        anvil_command, server_command, worker_command = commands(args)
        processes.append(subprocess.Popen(anvil_command, stdout=subprocess.DEVNULL))
        wait_ready(processes[-1], lambda: rpc_ready(args.rpc_port), "Anvil")
        processes.append(subprocess.Popen(server_command))
        wait_ready(processes[-1], lambda: api_ready(args.api_port), "Autopilot API", timeout=90)
        worker = subprocess.Popen(worker_command, start_new_session=True)
        processes.append(worker)
        print(f"Autopilot stack ready: http://127.0.0.1:{args.api_port}", flush=True)
        # Keep receipts and wallet exits reachable if proving stops. Price-sensitive
        # reserve orders still require settlement of their predecessor in Engine.
        reported = False
        while all(process.poll() is None for process in processes[:-1]):
            if worker.poll() is not None and not reported:
                print(
                    "Proof worker stopped. Inspect the receipt and worker log before restarting.",
                    file=sys.stderr,
                    flush=True,
                )
                reported = True
            time.sleep(0.25)
        raise RuntimeError("Anvil or the engine exited")
    except KeyboardInterrupt:
        return 0
    finally:
        stop(processes, worker)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data", type=Path, required=True, help="Private journal directory (preserved on shutdown)"
    )
    parser.add_argument("--api-port", type=int, default=29813)
    parser.add_argument("--rpc-port", type=int, default=18545)
    parser.add_argument("--relay-file", type=Path, help="Wallet gateway relay key file")
    parser.add_argument("--wallet-origin", help="Use wallet-based API sessions from this exact web origin")
    parser.add_argument("--audience", help="Externally visible API origin (defaults to loopback)")
    parser.add_argument("--allow-wallet", action="append", default=[])
    parser.add_argument("--capacity", type=int, default=8)
    parser.add_argument("--origin", help="Exact local browser origin passed to server.py")
    parser.add_argument("--pair-origin", help="Exact HTTPS browser origin passed to server.py")
    parser.add_argument("--pair-file", type=Path, help="Pair secret path passed to server.py")
    parser.add_argument("--paired-only", action="store_true")
    parser.add_argument(
        "--execution", action="store_true", help="Use policy.py's execution-proof worker mode"
    )
    parser.add_argument(
        "--reserve",
        action="store_true",
        help="Require wallet-funded Anvil test tokens and use the VM execution prover",
    )
    parser.add_argument("--binary", type=Path, default=NATIVE)
    parser.add_argument("--packages", type=Path, default=ARTIFACTS)
    parser.add_argument("--runner", type=Path, help="Override policy.py's selected prover runner")
    parser.add_argument("--elf", type=Path, help="Override policy.py's selected guest ELF")
    args = parser.parse_args()
    if args.relay_file and not args.wallet_origin:
        parser.error("Use --relay-file with --wallet-origin and --audience")
    if args.wallet_origin and (args.origin or args.pair_origin or args.reserve):
        parser.error("Choose a separate wallet gateway or a single paired engine")
    if args.reserve:
        args.execution = True

    def shutdown(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, shutdown)
    try:
        return run(args)
    except RuntimeError as error:
        parser.error(str(error))


if __name__ == "__main__":
    raise SystemExit(main())
