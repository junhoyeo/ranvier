# SPDX-License-Identifier: AGPL-3.0-or-later
# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
"""Known answers and direct transaction receipts for 0x0400 on disposable v498.

No external endpoint or private key is accepted. See qualification/run.py for
its public development account and in-container-only RPC transport.
"""
import hashlib
import json
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "qualification"))
import run

GENESIS = "0x3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650"
ADDRESS = "0x0000000000000000000000000000000000000400"


def main():
    wasm, output = map(lambda p: Path(p).resolve(), sys.argv[1:])
    run.check(not output.exists(), "report already exists")
    run.check(hashlib.sha256(wasm.read_bytes()).hexdigest() == run.SHA256, "wrong runtime Wasm")
    report = {"image": run.IMAGE, "release_sha256": run.SHA256, "address": ADDRESS}
    node = run.Node("ranvier-sha3-" + secrets.token_hex(6))
    docker = [*run.DOCKER, "run", "--rm", "--pull=never", "--network", "none",
              "--no-healthcheck", "--read-only", "--tmpfs", "/tmp:size=512m",
              "--memory=3g", "--cpus=2", "--pids-limit=256", "--entrypoint", run.BINARY]
    started = False
    try:
        with tempfile.TemporaryDirectory() as tmp:
            spec = json.loads(run.run(docker + ["-v", f"{wasm}:/qual/runtime.wasm:ro",
                "-e", "SUBTENSOR_LOCALNET_RUNTIME_WASM=/qual/runtime.wasm", run.IMAGE,
                "build-spec", "--chain", "dev", "--raw", "--disable-default-bootnode"]))
            code = bytes.fromhex(spec["genesis"]["raw"]["top"]["0x3a636f6465"][2:])
            run.check(hashlib.sha256(code).hexdigest() == run.SHA256, "genesis code mismatch")
            run.check(not spec["bootNodes"] and not spec["codeSubstitutes"], "unexpected spec overrides")
            path = Path(tmp) / "spec.json"
            path.write_text(json.dumps(spec))
            cid = run.run(docker + ["-d", "--name", node.name, "-v", f"{path}:/qual.json:ro", run.IMAGE,
                "--chain", "/qual.json", "--alice", "--base-path", "/tmp/chain",
                "--unsafe-force-node-key-generation", "--rpc-methods", "unsafe", "--sealing", "manual",
                "--no-mdns", "--no-telemetry", "--no-prometheus"])
            started = True
            info = json.loads(run.run([*run.DOCKER, "inspect", cid]))[0]
            run.check(info["HostConfig"]["NetworkMode"] == "none" and not info["HostConfig"].get("PortBindings"), "isolation")
            for _ in range(90):
                try:
                    if node.rpc("eth_chainId") == "0x2a":
                        break
                except subprocess.CalledProcessError:
                    pass
                time.sleep(0.5)
            genesis = node.rpc("chain_getBlockHash", 0)
            run.check(genesis == GENESIS and node.rpc("state_getRuntimeVersion", genesis)["specVersion"] == 498
                      and node.rpc("eth_chainId") == "0x2a" and node.rpc("system_health")["peers"] == 0, "identity")
            node.ready = True
            report.update(genesis=genesis, spec_version=498, chain_id=42, vectors=[])
            for label, data in [("empty", b""), ("abc", b"abc"), ("a3-200", bytes([0xa3]) * 200)]:
                payload = "0x" + data.hex()
                expected = "0x" + hashlib.sha3_256(data).hexdigest()
                result = node.rpc("eth_call", {"from": run.ALITH.address, "to": ADDRESS, "data": payload}, "latest")
                run.check(result.lower() == expected, (label, result, expected))
                receipt = node.tx(ADDRESS, payload, True, label)
                report["vectors"].append({"label": label, "input": payload, "expected": expected,
                                          "output": result, "receipt": receipt})
            block = node.rpc("eth_getBlockByNumber", "latest", False)
            report["latest_evm_block"] = {"hash": block["hash"], "number": block["number"],
                                          "gas_limit": int(block["gasLimit"], 16)}
            report["outcome"] = "pass"
    except Exception as exc:
        report.update(outcome="failed", error=str(exc))
        raise
    finally:
        try:
            report["transactions"] = node.rows
            output.write_text(json.dumps(report, indent=2) + "\n")
        finally:
            if started:
                run.run([*run.DOCKER, "stop", node.name], timeout=60)


if __name__ == "__main__":
    main()
