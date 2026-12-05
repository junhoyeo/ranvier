# SPDX-License-Identifier: AGPL-3.0-or-later
# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
"""Measure one native JMT witness with a frozen harness on disposable v498.

No external endpoint or private key is accepted. This primitive does not
establish exit authorization or resolve balances.
"""
import hashlib
import json
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from eth_abi import encode
from eth_utils import keccak, to_checksum_address

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "qualification"))
import run

GENESIS = "0x3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650"
ADDRESS = "0x0000000000000000000000000000000000000400"


def main():
    wasm, output, checkout = map(lambda p: Path(p).resolve(), sys.argv[1:])
    expected = "bac60f1e51ca0c7b464a7f55055bcdba3e798ea5"
    revision = run.run(["git", "rev-parse", "HEAD"], cwd=checkout)
    run.check(revision == expected, "wrong harness commit")
    run.check(not run.run(["git", "status", "--porcelain", "--untracked-files=no", "--", "contracts/aptos-jmt", "proofs/pinned-state-row/fixture"], cwd=checkout), "dirty harness or fixture")
    artifact = checkout / "contracts/aptos-jmt/out/JmtHarness.sol/JmtHarness.json"
    fixture = checkout / "proofs/pinned-state-row/fixture"
    run.check(not output.exists(), "report already exists")
    run.check(hashlib.sha256(wasm.read_bytes()).hexdigest() == run.SHA256, "wrong runtime Wasm")
    report = {"image": run.IMAGE, "release_sha256": run.SHA256}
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
            report.update(genesis=genesis, spec_version=498, chain_id=42,
                          harness_commit=revision, artifact_sha256=hashlib.sha256(artifact.read_bytes()).hexdigest())
            artifact_json = json.loads(artifact.read_text())
            for source, metadata in artifact_json["metadata"]["sources"].items():
                content = (checkout / "contracts/aptos-jmt" / source).read_bytes()
                run.check("0x" + keccak(content).hex() == metadata["keccak256"], "stale artifact source")
            creation = artifact_json["bytecode"]["object"]
            report["creation_code_sha256"] = hashlib.sha256(bytes.fromhex(creation.removeprefix("0x"))).hexdigest()
            report["runtime_code_sha256"] = hashlib.sha256(bytes.fromhex(artifact_json["deployedBytecode"]["object"].removeprefix("0x"))).hexdigest()
            deployment = node.tx(None, creation, True, "deploy harness")
            contract = to_checksum_address(deployment["contractAddress"])
            code = node.rpc("eth_getCode", contract, "latest")
            run.check(code.lower() == artifact_json["deployedBytecode"]["object"].lower(), "runtime code mismatch")
            witness = (fixture / "before.witness").read_bytes()
            run.check(len(witness) == 85 + 14 * 32 and witness[0] == 18 and witness[19] == 1 and witness[84] == 14, "unexpected fixture layout")
            root = (fixture / "before.root").read_bytes()
            physical_key = b"\x01" + (fixture / "handle.bcs").read_bytes() + (fixture / "key.bin").read_bytes()
            siblings = [witness[i:i + 32] for i in range(85, len(witness), 32)]
            signature = "verify(bytes32,bytes,bool,bytes,(bool,bytes32,bytes32,bytes32[]))"
            args = [root, physical_key, True, witness[1:19], (True, witness[20:52], witness[52:84], siblings)]
            data = "0x" + (keccak(text=signature)[:4] + encode(["bytes32", "bytes", "bool", "bytes", "(bool,bytes32,bytes32,bytes32[])"], args)).hex()
            result = node.rpc("eth_call", {"from": run.ALITH.address, "to": contract, "data": data}, "latest")
            run.check(int(result, 16) == 1, "fixture failed")
            receipt = node.tx(contract, data, True, "native 14-sibling membership")
            report.update(fixture_sha256=hashlib.sha256(witness).hexdigest(), sibling_count=14,
                          calldata=data, call_result=result, receipt=receipt, contract=contract)
            absence_key = physical_key + bytes.fromhex("ad7e0000")
            absence_args = [root, absence_key, False, b"", (True, witness[20:52], witness[52:84], siblings)]
            absence_data = "0x" + (keccak(text=signature)[:4] + encode(["bytes32", "bytes", "bool", "bytes", "(bool,bytes32,bytes32,bytes32[])"], absence_args)).hex()
            absence_result = node.rpc("eth_call", {"from": run.ALITH.address, "to": contract, "data": absence_data}, "latest")
            run.check(int(absence_result, 16) == 1, "derived absence failed")
            absence_receipt = node.tx(contract, absence_data, True, "derived neighbor absence")
            report["derived_neighbor_absence"] = {"calldata": absence_data, "call_result": absence_result,
                                                   "receipt": absence_receipt}
            zero = bytes(32)
            stress_root = bytes.fromhex("2d1374534829d5f5098c7798371c38e81e13ba4a5ec731f36e36a3f780f3f08f")
            stress_args = [stress_root, b"\x12", False, b"", (False, zero, zero, [zero] * 256)]
            stress_data = "0x" + (keccak(text=signature)[:4] + encode(["bytes32", "bytes", "bool", "bytes", "(bool,bytes32,bytes32,bytes32[])"], stress_args)).hex()
            stress_result = node.rpc("eth_call", {"from": run.ALITH.address, "to": contract, "data": stress_data}, "latest")
            run.check(int(stress_result, 16) == 1, "synthetic depth stress failed")
            stress_receipt = node.tx(contract, stress_data, True, "synthetic 256-sibling absence")
            report["synthetic_depth_256"] = {"calldata": stress_data, "call_result": stress_result,
                                             "receipt": stress_receipt}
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
