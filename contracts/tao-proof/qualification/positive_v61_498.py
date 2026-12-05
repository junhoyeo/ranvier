# SPDX-License-Identifier: AGPL-3.0-or-later
import argparse, hashlib, json, secrets, subprocess, tempfile, time
from pathlib import Path
from eth_utils import keccak, to_checksum_address
import run
WASM_SHA, IMAGE, BINARY = run.SHA256, run.IMAGE, run.BINARY
GENESIS = "0x3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650"

def proof_check(node, report, proof, public):
    artifact_path = run.ROOT / "out/v6.1.0-498/SP1VerifierGroth16.sol/SP1Verifier.json"
    artifact = json.loads(artifact_path.read_text())
    runtime = bytes.fromhex(artifact["deployedBytecode"]["object"].removeprefix("0x"))
    expected = "0xaaf10f2e6718e4ed6bfb84b14a5f6f4fab73179c111d9c5fa06d48b271ab15cc"
    run.check("0x" + keccak(runtime).hex() == expected, "wrong artifact runtime")
    run.check(len(proof) == 356 and len(public) == 873, "wrong lengths")
    vk = bytes.fromhex("00789e57b7f9f702bd2e25d97ba4be72d48023b08c2a03affd4fb1ccea8129a8")
    receipt = node.tx(None, artifact["bytecode"]["object"], True, "deploy adapted verifier")
    verifier = to_checksum_address(receipt["contractAddress"])
    run.check(node.rpc("eth_getCode", verifier, "latest").lower() == "0x" + runtime.hex(), "deployed runtime mismatch")
    signature = "verifyProof(bytes32,bytes,bytes)"
    node.tx(verifier, run.data(signature, vk, public, proof), True, "valid proof")
    bad_public = bytearray(public); bad_public[-1] ^= 1
    node.tx(verifier, run.data(signature, vk, bytes(bad_public), proof), False, "altered public values")
    bad_proof = bytearray(proof); bad_proof[-1] ^= 1
    node.tx(verifier, run.data(signature, vk, public, bytes(bad_proof)), False, "altered proof")
    report.update(verifier=verifier, runtime_codehash=expected, vkey="0x"+vk.hex(), proof_sha256=hashlib.sha256(proof).hexdigest(), public_sha256=hashlib.sha256(public).hexdigest(), note="verifier-only test with synthetic payment context; no settlement or payout")

def main():
    parser = argparse.ArgumentParser(description="Verify the pinned synthetic v6.1 proof on an isolated 498 chain")
    parser.add_argument("wasm", type=Path)
    parser.add_argument("proof", type=Path)
    parser.add_argument("public_values", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    wasm = args.wasm.resolve()
    report_path = args.report.resolve()
    proof = args.proof.read_bytes()
    public = args.public_values.read_bytes()
    run.check(hashlib.sha256(proof).hexdigest() == "4a56705a67dfd0389be079ab815eab26c1f511d6ddade63a3e345f34204d50e9", "wrong proof")
    run.check(hashlib.sha256(public).hexdigest() == "ead41f43550dfb40a795f8f382f69b1359db5041152329633a66e42b41f7558a", "wrong public values")
    run.check(not report_path.exists(), "use a new report path")
    run.check(run.SOCKET.is_socket(), "local Docker Unix socket unavailable")
    run.check(hashlib.sha256(wasm.read_bytes()).hexdigest() == WASM_SHA, "wrong Wasm")
    report = {"image": IMAGE, "release_sha256": WASM_SHA, "started": time.strftime("%Y-%m-%dT%H:%M:%S%z")}

    node = run.Node("ranvier-paired-" + secrets.token_hex(6))
    report["container"] = node.name
    docker = [
        *run.DOCKER, "run", "--rm", "--pull=never", "--network", "none", "--no-healthcheck",
        "--read-only", "--tmpfs", "/tmp:size=512m", "--memory=3g", "--cpus=2", "--pids-limit=256",
        "--entrypoint", BINARY,
    ]
    container_id = None
    try:
        with tempfile.TemporaryDirectory() as tmp:
            spec = json.loads(run.run(docker + [
                "-v", f"{wasm}:/qual/runtime.wasm:ro",
                "-e", "SUBTENSOR_LOCALNET_RUNTIME_WASM=/qual/runtime.wasm",
                IMAGE, "build-spec", "--chain", "dev", "--raw", "--disable-default-bootnode",
            ]))
            run.check(hashlib.sha256(bytes.fromhex(spec["genesis"]["raw"]["top"]["0x3a636f6465"][2:])).hexdigest() == WASM_SHA, "spec code mismatch")
            run.check(not spec["bootNodes"] and not spec["codeSubstitutes"], "unexpected overrides")
            path = Path(tmp) / "qual.json"
            path.write_text(json.dumps(spec))
            container_id = run.run(docker + [
                "-d", "--name", node.name, "-v", f"{path}:/qual.json:ro", IMAGE,
                "--chain", "/qual.json", "--alice", "--base-path", "/tmp/chain",
                "--unsafe-force-node-key-generation", "--rpc-methods", "unsafe",
                "--sealing", "manual", "--no-mdns", "--no-telemetry", "--no-prometheus",
            ])
            report["container_id"] = container_id
            info = json.loads(run.run([*run.DOCKER, "inspect", container_id]))[0]
            run.check(info["HostConfig"]["NetworkMode"] == "none" and not info["HostConfig"].get("PortBindings"), "isolation missing")
            for _ in range(90):
                try:
                    if node.rpc("eth_chainId") == "0x2a":
                        break
                except subprocess.CalledProcessError:
                    run.check(subprocess.run([*run.DOCKER, "inspect", node.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10).returncode == 0, "node exited before RPC")
                time.sleep(0.5)
            genesis = node.rpc("chain_getBlockHash", 0)
            run.check(
                genesis == GENESIS and node.rpc("state_getRuntimeVersion", genesis)["specVersion"] == 498
                and node.rpc("eth_chainId") == "0x2a" and node.rpc("system_health")["peers"] == 0,
                "node identity mismatch",
            )
            report.update(substrate_genesis=genesis, spec_version=498, chain_id=42, peers=0)
            node.ready = True

            proof_check(node, report, proof, public)
            report["live_head"] = node.rpc("chain_getBlockHash")
            report["transactions"] = node.rows
            report["outcome"] = "pass"
    except Exception as exc:
        report.update(outcome="failed", error=str(exc))
        report["transactions"] = node.rows
        raise
    finally:
        try:
            if container_id is not None:
                subprocess.run([*run.DOCKER, "stop", container_id], timeout=60, check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as exc:
            report.update(outcome="failed", cleanup_error=str(exc))
            raise
        finally:
            with report_path.open("x") as output:
                json.dump(report, output, indent=2, default=lambda b: "0x" + b.hex())
                output.write("\n")


if __name__ == "__main__":
    main()
