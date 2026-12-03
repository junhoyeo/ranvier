# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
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

import publication_capture
import run

wasm = Path(sys.argv[1]).resolve()
report_path = Path(sys.argv[2]).resolve()
run.check(not report_path.exists(), "use a new report path")
run.check(run.SOCKET.is_socket(), "local Docker Unix socket unavailable")
run.check(hashlib.sha256(wasm.read_bytes()).hexdigest() == run.SHA256, "wrong Wasm")
run.check(
    shutil.disk_usage(run.ROOT).free > 13 * 1024**3, "requires more than 13 GiB free"
)
publication_capture.layout_slots(publication_capture.artifact()["storageLayout"], bytes(32))
run.check(run.run([*run.DOCKER, "image", "inspect", run.IMAGE, "--format", "{{.Id}}"])
          == "sha256:fbe5ff50a1e9ced01aaa39f53d9e4661612c333469caad6fe12717df15d29422", "pinned local image missing")
run.check(shutil.disk_usage(run.ROOT).free > 13 * 1024**3, "disk below launch threshold")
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
        container_id = run.run(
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
        report["container_id"] = container_id
        info = json.loads(run.run([*run.DOCKER, "inspect", container_id]))[0]
        run.check(info["HostConfig"]["NetworkMode"] == "none", "network isolation missing")
        run.check(not info["HostConfig"].get("PortBindings"), "published ports")
        run.check(not info["NetworkSettings"].get("Ports"), "exposed ports")
        run.check(info["Image"] == "sha256:fbe5ff50a1e9ced01aaa39f53d9e4661612c333469caad6fe12717df15d29422", "wrong image")
        report["docker_inspect_isolation"] = {"network": "none", "ports": info["NetworkSettings"].get("Ports"), "image": info["Image"]}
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
                        timeout=10,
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
            and genesis == "0x3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650"
            and node.rpc("state_getRuntimeVersion", genesis).get("stateVersion") == 1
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
        publication_capture.cases(node, evm, report)
        for i, capture in enumerate(report["captures"]):
            output = report_path.with_name(report_path.name + f".proof-{i}.json")
            run.check(not output.exists(), "proof capture path already exists")
            output.write_text(json.dumps(capture, indent=2))
        report["live_head"] = node.rpc("chain_getBlockHash")
        report["outcome"] = "pass"
except Exception as exc:
    report.update(outcome="failed", error=str(exc))
    # Preserve our isolated node for evidence recovery and explicit owner teardown.
    raise
finally:
    report_path.write_text(
        json.dumps(report, indent=2, default=lambda b: "0x" + b.hex()) + "\n"
    )
