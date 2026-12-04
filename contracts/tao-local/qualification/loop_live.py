# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
"""Create a network-isolated private 498 chain and retain it for local readback."""

import hashlib
import json
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import loop_deposits
import run

wasm = Path(sys.argv[1]).resolve()
report_path = Path(sys.argv[2]).resolve()
run.check(not report_path.exists(), "use a new report path")
run.check(hashlib.sha256(wasm.read_bytes()).hexdigest() == run.SHA256, "wrong Wasm")
run.check(
    shutil.disk_usage(run.ROOT).free > 11 * 1024**3, "requires more than 11 GiB free"
)
node = run.Node("ranvier-loop-live-" + secrets.token_hex(6))
report = dict(
    image=run.IMAGE,
    release_sha256=run.SHA256,
    transactions=node.rows,
    container=node.name,
)
docker = [
    *run.DOCKER,
    "run",
    "--rm",
    "--pull=never",
    "--network",
    "none",
    "--no-healthcheck",
    "--read-only",
    "--tmpfs",
    "/tmp:size=512m",
    "--memory=3g",
    "--cpus=2",
    "--pids-limit=256",
    "--entrypoint",
    run.BINARY,
]
started = False
try:
    with tempfile.TemporaryDirectory() as tmp:
        spec = json.loads(
            run.run(
                docker
                + [
                    "-v",
                    f"{wasm}:/qual/runtime.wasm:ro",
                    "-e",
                    "SUBTENSOR_LOCALNET_RUNTIME_WASM=/qual/runtime.wasm",
                    run.IMAGE,
                    "build-spec",
                    "--chain",
                    "dev",
                    "--raw",
                    "--disable-default-bootnode",
                ]
            )
        )
        run.check(
            hashlib.sha256(
                bytes.fromhex(spec["genesis"]["raw"]["top"]["0x3a636f6465"][2:])
            ).hexdigest()
            == run.SHA256,
            "spec code mismatch",
        )
        run.check(
            not spec["bootNodes"] and not spec["codeSubstitutes"],
            "unexpected overrides",
        )
        path = Path(tmp) / "qual.json"
        path.write_text(json.dumps(spec))
        run.run(
            docker
            + [
                "-d",
                "--name",
                node.name,
                "-v",
                f"{path}:/qual.json:ro",
                run.IMAGE,
                "--chain",
                "/qual.json",
                "--alice",
                "--base-path",
                "/tmp/chain",
                "--unsafe-force-node-key-generation",
                "--rpc-methods",
                "unsafe",
                "--sealing",
                "manual",
                "--no-mdns",
                "--no-telemetry",
                "--no-prometheus",
            ]
        )
        started = True
        for _ in range(90):
            try:
                if node.rpc("eth_chainId") == "0x2a":
                    break
            except subprocess.CalledProcessError:
                run.check(
                    subprocess.run(
                        [*run.DOCKER, "inspect", node.name],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    ).returncode
                    == 0,
                    "node exited before RPC",
                )
            time.sleep(0.5)
        genesis = node.rpc("chain_getBlockHash", 0)
        code = node.rpc("state_getStorageHash", "0x3a636f6465", genesis)
        evm = node.rpc("eth_getBlockByNumber", "0x0", False)["hash"]
        version = node.rpc("state_getRuntimeVersion", genesis)["specVersion"]
        run.check(
            code == run.CODE_HASH
            and node.rpc("eth_chainId") == "0x2a"
            and version == 498
            and node.rpc("system_health")["peers"] == 0,
            "identity mismatch",
        )
        run.check(node.rpc("chain_getBlockHash") == genesis, "not fresh genesis")
        report.update(
            substrate_genesis=genesis,
            evm_genesis=evm,
            spec_version=version,
            code_hash=code,
            chain_id=42,
            peers=0,
        )
        node.ready = True
        loop_deposits.cases(node, evm, report)
        report["live_head"] = node.rpc("chain_getBlockHash")
        report["outcome"] = "pass"
except Exception as exc:
    report.update(outcome="failed", error=str(exc))
    if started:
        subprocess.run([*run.DOCKER, "stop", node.name], check=False)
    raise
finally:
    report_path.write_text(
        json.dumps(report, indent=2, default=lambda b: "0x" + b.hex()) + "\n"
    )
