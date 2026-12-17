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


def stop(processes, worker=None, sidecars=(), timeout=8):
    """Stop owned children, interrupting all worker groups before API/Anvil."""
    workers = [candidate for candidate in (worker, *sidecars) if candidate is not None]
    for candidate in workers:
        if candidate.poll() is not None:
            continue
        try:
            os.killpg(candidate.pid, signal.SIGINT)
            candidate.wait(timeout=min(timeout, 5))
        except ProcessLookupError:
            # Unit tests and older launchers may supply an owned worker outside its own session.
            candidate.terminate()
            candidate.wait(timeout=min(timeout, 5))
        except subprocess.TimeoutExpired:
            try:
                os.killpg(candidate.pid, signal.SIGTERM)
                candidate.wait(timeout=2)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                try:
                    os.killpg(candidate.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                candidate.wait()
    live = [process for process in processes if process not in workers and process.poll() is None]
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
    if args.reserve:
        # Wallet verification reads the original settlement block, including after exits.
        anvil_command.append("--preserve-historical-states")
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
    native_workers = []
    if args.native_chain:
        kind = "execution" if args.execution else "policy"
        common = [args.native_chain, args.native_deployment, args.data, "--kind", kind]
        if args.wallet_origin:
            common.append("--fleet")
        prefix = ["uv", "run", "--offline"]
        native_workers.append(
            [*prefix, ROOT / "tools/autopilot/native_receipts.py", "worker", *common, "--settle-market"]
        )
        if args.native_verifier:
            native_workers.append(
                [
                    *prefix,
                    ROOT / "tools/autopilot/finalize_jobs.py",
                    *common,
                    "--verifier",
                    args.native_verifier,
                    *(["--trie-verifier", args.trie_verifier] if args.trie_verifier else []),
                ]
            )
    return anvil_command, server_command, worker_command, native_workers


def validate_native_sidecar(args):
    """Accept only an explicit local private-chain deployment pair."""
    if bool(args.native_chain) != bool(args.native_deployment):
        raise RuntimeError("--native-chain and --native-deployment must be supplied together")
    if args.native_verifier and not args.native_chain:
        raise RuntimeError("--native-verifier requires --native-chain and --native-deployment")
    if args.trie_verifier:
        if not args.native_verifier:
            raise RuntimeError("--trie-verifier requires --native-verifier")
        if not args.trie_verifier.is_file() or not os.access(args.trie_verifier, os.X_OK):
            raise RuntimeError("--trie-verifier must be an executable read_proof binary")
    if not args.native_chain:
        return
    if args.native_verifier and (
        not args.native_verifier.is_file() or not os.access(args.native_verifier, os.X_OK)
    ):
        raise RuntimeError("--native-verifier must be an executable Frontier verifier")
    if args.reserve:
        raise RuntimeError("--native-chain is incompatible with --reserve")
    for directory, marker, option in (
        (args.native_chain, "native-chain.json", "--native-chain"),
        (args.native_deployment, "board.json", "--native-deployment"),
    ):
        if not directory.is_dir() or not (directory / marker).is_file():
            raise RuntimeError(f"{option} must be an existing directory containing {marker}")


def run(args):
    if bool(args.pair_origin) != bool(args.pair_file):
        raise RuntimeError("--pair-origin and --pair-file must be supplied together")
    if args.paired_only and not args.pair_origin:
        raise RuntimeError("--paired-only requires --pair-origin and --pair-file")
    if args.api_port == args.rpc_port:
        raise RuntimeError("API and RPC ports must differ")
    validate_native_sidecar(args)
    free_port(args.api_port)
    free_port(args.rpc_port)
    args.data.mkdir(mode=0o700, parents=True, exist_ok=True)
    processes = []
    worker = None
    sidecars = []
    try:
        anvil_command, server_command, worker_command, sidecar_commands = commands(args)
        processes.append(subprocess.Popen(anvil_command, stdout=subprocess.DEVNULL))
        wait_ready(processes[-1], lambda: rpc_ready(args.rpc_port), "Anvil")
        processes.append(subprocess.Popen(server_command))
        wait_ready(processes[-1], lambda: api_ready(args.api_port), "Autopilot API", timeout=90)
        worker = subprocess.Popen(worker_command, start_new_session=True)
        processes.append(worker)
        # Sidecars only begin after the loopback API has passed readiness. A
        # failure is deliberately non-fatal: API/Anvil and local proof worker
        # remain available while the operator inspects the private ledger.
        for command in sidecar_commands:
            sidecar = subprocess.Popen(command, start_new_session=True)
            sidecars.append(sidecar)
            processes.append(sidecar)
        print(f"Autopilot stack ready: http://127.0.0.1:{args.api_port}", flush=True)
        # Keep receipts and wallet exits reachable if proving stops. Price-sensitive
        # reserve orders still require settlement of their predecessor in Engine.
        workers = [
            ("Proof worker", worker),
            *zip(("Private settlement worker", "Private finality worker"), sidecars),
        ]
        reported = set()
        while all(process.poll() is None for process in processes[:2]):
            for label, candidate in workers:
                if candidate.poll() is not None and label not in reported:
                    reported.add(label)
                    print(
                        f"{label} stopped. Inspect its log before restarting.",
                        file=sys.stderr,
                        flush=True,
                    )
            time.sleep(0.25)
        raise RuntimeError("Anvil or the engine exited")
    except KeyboardInterrupt:
        return 0
    finally:
        stop(processes, worker, sidecars)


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
    parser.add_argument(
        "--native-verifier", type=Path, help="Also verify private finality with this local Frontier verifier"
    )
    parser.add_argument(
        "--trie-verifier", type=Path, help="Authenticate private contract code and balances with read_proof"
    )
    parser.add_argument(
        "--native-chain", type=Path, help="Private Subtensor chain directory containing native-chain.json"
    )
    parser.add_argument(
        "--native-deployment", type=Path, help="Private receipt deployment directory containing board.json"
    )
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
    if args.reserve and (args.relay_file or args.audience):
        parser.error("Wallet-funded test reserves require a loopback gateway")
    if args.wallet_origin and (args.origin or args.pair_origin):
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
