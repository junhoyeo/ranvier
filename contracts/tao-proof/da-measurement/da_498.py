# SPDX-License-Identifier: AGPL-3.0-or-later
# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
"""Measure paired publication transactions on a disposable v498 chain.

No external endpoint or private key is accepted. Inputs are measured byte
fixtures, not a claim that the contract implements data availability.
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
    wasm, output, manifest_path = map(lambda p: Path(p).resolve(), sys.argv[1:])
    manifest = json.loads(manifest_path.read_text())
    records = manifest["records"]
    run.check(len(records) == 3, "expected three fixture records")
    fixtures = []
    for record in records:
        run.check(Path(record["file"]).name == record["file"], "fixture must be next to manifest")
        fixture = manifest_path.parent / record["file"]
        content = fixture.read_bytes()
        run.check(len(content) == record["actual_bytes"] and hashlib.sha256(content).hexdigest() == record["sha256"], "fixture mismatch")
        fixtures.append(fixture)
    artifact = Path(__file__).resolve().parent / "out/CalldataPublication.sol/CalldataPublication.json"
    a = json.loads(artifact.read_text())
    source = Path(__file__).resolve().parent / "src/CalldataPublication.sol"
    run.check("0x" + keccak(source.read_bytes()).hex() == a["metadata"]["sources"]["src/CalldataPublication.sol"]["keccak256"], "stale artifact")
    run.check(not output.exists(), "report already exists")
    run.check(hashlib.sha256(wasm.read_bytes()).hexdigest() == run.SHA256, "wrong runtime Wasm")
    report = {"image": run.IMAGE, "release_sha256": run.SHA256,
              "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
              "fixture_manifest": manifest, "manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest()}
    node = run.Node("ranvier-sha3-" + secrets.token_hex(6))
    docker = [*run.DOCKER, "run", "--rm", "--pull=never", "--network", "none",
              "--no-healthcheck", "--read-only", "--tmpfs", "/tmp:size=512m",
              "--memory=3g", "--cpus=2", "--pids-limit=256", "--entrypoint", run.BINARY]
    started = False
    try:
        with tempfile.TemporaryDirectory() as tmp:
            spec = json.loads(run.run(docker + ["-v", f"{wasm}:/qual/runtime.wasm:ro",
                "-e", "SUBTENSOR_LOCALNET_RUNTIME_WASM=/qual/runtime.wasm", run.IMAGE,
                "build-spec", "--chain", "dev", "--raw", "--disable-default-bootnode"], timeout=120))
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
            report.update(genesis=genesis, spec_version=498, chain_id=42, cases=[])
            deploy = node.tx(None, a["bytecode"]["object"], True, "deploy publication control")
            contract = to_checksum_address(deploy["contractAddress"])
            code = node.rpc("eth_getCode", contract, "latest")
            run.check(code.lower() == a["deployedBytecode"]["object"].lower(), "runtime mismatch")
            event_topic = "0x" + keccak(text="Published(bytes32,uint256)").hex()
            report["contract"] = contract
            report["deployment_receipt"] = deploy
            for fixture, record in zip(fixtures, records):
                batch = fixture.read_bytes()
                run.check(hashlib.sha256(batch).hexdigest() == record["sha256"], "fixture changed")
                case = {"fixture": fixture.name, "batch_bytes": len(batch),
                        "batch_sha256": hashlib.sha256(batch).hexdigest(), "results": []}
                for label, signature, digest in [
                    ("keccak256", "publishKeccak(bytes)", keccak(batch)),
                    ("sha256", "publishSha256(bytes)", hashlib.sha256(batch).digest()),
                ]:
                    data = keccak(text=signature)[:4] + encode(["bytes"], [batch])
                    zeros = data.count(0)
                    calldata_gas = 4 * zeros + 16 * (len(data) - zeros)
                    receipt = node.tx(contract, "0x" + data.hex(), True, fixture.name + " " + label)
                    logs = receipt["logs"]
                    run.check(len(logs) == 1 and logs[0]["address"].lower() == contract.lower()
                              and [x.lower() for x in logs[0]["topics"]] == [event_topic, "0x" + digest.hex()]
                              and int(logs[0]["data"], 16) == len(batch), "unexpected publication event")
                    gas = int(receipt["gasUsed"], 16)
                    intrinsic_model = 21000 + calldata_gas
                    run.check(gas >= intrinsic_model, "gas below stated 4/16 intrinsic model")
                    case["results"].append({"hash": label, "calldata": "0x" + data.hex(),
                        "calldata_bytes": len(data), "zero_bytes": zeros,
                        "nonzero_bytes": len(data) - zeros, "receipt": receipt,
                        "modeled_intrinsic_base": 21000, "modeled_calldata_gas_4_16": calldata_gas,
                        "receipt_minus_modeled_intrinsic": gas - intrinsic_model})
                report["cases"].append(case)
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
