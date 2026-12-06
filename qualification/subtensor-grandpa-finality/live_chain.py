# /// script
# requires-python = ">=3.11"
# dependencies = ["xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Persistent, network-isolated spec-498 chain and raw live evidence capture.

Capture is NOT verification; verify all returned headers, finality and proofs
independently before using them. Only public development keys are used.
"""
import argparse
import hashlib
import json
import secrets
import subprocess
import time
from pathlib import Path

import capture_grandpa as c


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def command(*args, **kwargs):
    return c.run([*c.DOCKER, *args], **kwargs)


def node_for(directory):
    meta = json.loads((directory / "chain.json").read_text())
    info = json.loads(command("inspect", meta["container_id"]))[0]
    c.check(info["Id"] == meta["container_id"] and info["Name"] == "/" + meta["name"], "container identity mismatch")
    mounts = {m["Destination"]: m["Source"] for m in info["Mounts"]}
    c.check(mounts.get("/qual.json") == str(directory / "spec.json") and mounts.get("/ks") == str(directory / "keystore"), "container mounts mismatch")
    c.check(info["State"]["Running"], "node container stopped")
    c.check(info["HostConfig"]["NetworkMode"] == "none", "node is not isolated")
    c.check(not info["HostConfig"].get("PortBindings"), "published ports")
    c.check(info["Image"] == c.IMAGE_ID, "wrong image")
    node = c.Node(meta["container_id"])
    return node


def check_identity(node):
    genesis = node.rpc("chain_getBlockHash", 0)
    version = node.rpc("state_getRuntimeVersion", genesis)
    c.check(genesis == c.GENESIS and node.rpc("state_getStorageHash", "0x3a636f6465", genesis) == c.CODE_HASH and version["specVersion"] == 498 and version["stateVersion"] == 1 and version["transactionVersion"] == 2 and node.rpc("eth_chainId") == "0x2a" and node.rpc("system_health")["peers"] == 0, "identity mismatch")
    head = node.rpc("chain_getFinalizedHead")
    current = node.rpc("state_getRuntimeVersion", head)
    c.check(current["specVersion"] == 498 and current["stateVersion"] == 1 and current["transactionVersion"] == 2 and node.rpc("state_getStorageHash", "0x3a636f6465", head) == c.CODE_HASH, "current runtime changed")
    return genesis, version


def start(directory, wasm):
    c.check(not directory.exists(), "evidence directory already exists")
    c.check(hashlib.sha256(wasm.read_bytes()).hexdigest() == c.SHA256, "wrong runtime Wasm")
    directory.mkdir(parents=True)
    specfile = directory / "spec.json"
    keys = directory / "keystore"
    keys.mkdir(mode=0o700)
    docker = [*c.DOCKER, "run", "--rm", "--pull=never", "--network", "none", "--entrypoint", c.BINARY]
    spec = json.loads(c.run(docker + ["-v", f"{wasm}:/qual/runtime.wasm:ro", "-e", "SUBTENSOR_LOCALNET_RUNTIME_WASM=/qual/runtime.wasm", c.IMAGE, "build-spec", "--chain", "dev", "--raw", "--disable-default-bootnode"]))
    top = spec["genesis"]["raw"]["top"]
    c.check(hashlib.sha256(bytes.fromhex(top["0x3a636f6465"][2:])).hexdigest() == c.SHA256, "spec runtime mismatch")
    c.check(not spec["bootNodes"] and not spec["codeSubstitutes"], "unexpected spec overrides")
    key = "0x" + (c.twox128("Grandpa") + c.twox128("Authorities")).hex()
    c.check(c.decode_authority_list(bytes.fromhex(top[key][2:])) == [(c.AUTHORITY_GRANDPA_ED25519, 1)], "wrong authorities")
    write_json(specfile, spec)
    for scheme, kind in (("sr25519", "aura"), ("ed25519", "gran")):
        c.run(docker + ["-v", f"{specfile}:/qual.json:ro", "-v", f"{keys}:/ks", c.IMAGE, "key", "insert", "--chain", "/qual.json", "--keystore-path", "/ks", "--scheme", scheme, "--suri", "//One", "--key-type", kind])
    c.check(len(list(keys.iterdir())) == 2, "incomplete keystore")
    name = "ranvier-205-" + secrets.token_hex(6)
    container = c.run([*c.DOCKER, "run", "-d", "--name", name, "--pull=never", "--network", "none", "--no-healthcheck", "--read-only", "--tmpfs", "/tmp:size=256m", "--tmpfs", "/db:size=1024m", "--memory=3g", "--cpus=2", "--pids-limit=256", "--log-opt", "max-size=10m", "--log-opt", "max-file=2", "-v", f"{specfile}:/qual.json:ro", "-v", f"{keys}:/ks", "--entrypoint", c.BINARY, c.IMAGE, "--chain", "/qual.json", "--validator", "--base-path", "/db", "--keystore-path", "/ks", "--unsafe-force-node-key-generation", "--rpc-methods", "unsafe", "--state-pruning", "archive", "--no-mdns", "--no-telemetry", "--no-prometheus"])
    write_json(directory / "chain.json", {"container_id": container, "name": name, "runtime_sha256": c.SHA256, "authority": "//One", "network": "none", "db_tmpfs_mb": 1024})
    node = node_for(directory)
    for _ in range(90):
        try:
            genesis, version = check_identity(node)
            print(json.dumps({"container_id": container, "genesis": genesis, "version": version}))
            return
        except (subprocess.CalledProcessError, json.JSONDecodeError):
            time.sleep(0.5)
    raise RuntimeError("RPC did not become ready; inspect chain.json and docker logs")


def capture(directory, destination, minimum, keys):
    node = node_for(directory)
    check_identity(node)
    head = node.rpc("chain_getFinalizedHead")
    number = int(node.rpc("chain_getHeader", head)["number"], 16)
    c.check(number >= minimum, "finalized head has not reached minimum")
    target = None
    for n in range(number, max(minimum, 1) - 1, -1):
        h = node.rpc("chain_getBlockHash", n)
        block = node.rpc("chain_getBlock", h)
        if block.get("justifications"):
            target = (n, h)
            break
    c.check(target is not None, "no stored justification covers minimum; retry after next persisted justification")
    c.check(not destination.exists(), "capture directory already exists")
    destination.mkdir(parents=True)
    n, h = target
    headers = []
    export = bytearray(n.to_bytes(8, "little"))
    for i in range(1, n + 1):
        bh = node.rpc("chain_getBlockHash", i)
        row = node.rpc("chain_getBlock", bh)
        signed = row["block"]
        encoded = c.scale_header(signed["header"])
        c.check("0x" + hashlib.blake2b(encoded, digest_size=32).hexdigest() == bh, "header hash mismatch")
        extrinsics = signed["extrinsics"]
        js = row.get("justifications")
        export.extend(encoded + c.compact(len(extrinsics)))
        for extrinsic in extrinsics:
            export.extend(bytes.fromhex(extrinsic.removeprefix("0x")))
        if js is None:
            export.extend(b"\x00")
        else:
            export.extend(b"\x01" + c.compact(len(js)))
            for engine, justification in js:
                engine_bytes = bytes(engine)
                data = bytes(justification)
                c.check(len(engine_bytes) == 4, "bad consensus engine id")
                export.extend(engine_bytes + c.compact(len(data)) + data)
        headers.append({"hash": bh, "header_scale": "0x" + encoded.hex(), "header": signed["header"]})
    c.check(headers[-1]["hash"] == h, "target changed during capture")
    c.check(len(c.parse_export(export)) == n, "generated export failed structural parse")
    (destination / "export.bin").write_bytes(export)
    write_json(destination / "headers.json", headers)
    for index, key in enumerate(keys):
        proof = node.raw_rpc("state_getReadProof", [key], h)
        c.check(proof.get("result", {}).get("at") == h, "proof at mismatch")
        write_json(destination / f"proof-{index}.json", {"key": key, **proof})
    write_json(destination / "capture.json", {"verified": False, "genesis": c.GENESIS, "finalized_head": h, "finalized_number": n, "rpc_finalized_head": head, "rpc_finalized_number": number, "proof_keys": keys})
    manifest = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in destination.iterdir() if p.is_file()}
    write_json(destination / "sha256.json", manifest)
    print(json.dumps({"capture": str(destination), "target": h, "number": n, "verified": False}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("start"); p.add_argument("directory", type=Path); p.add_argument("wasm", type=Path)
    p = sub.add_parser("rpc"); p.add_argument("directory", type=Path); p.add_argument("method"); p.add_argument("params", help="JSON array")
    p = sub.add_parser("capture"); p.add_argument("directory", type=Path); p.add_argument("destination", type=Path); p.add_argument("--minimum", type=int, required=True); p.add_argument("--key", action="append", default=[])
    p = sub.add_parser("proof"); p.add_argument("directory", type=Path); p.add_argument("block_hash"); p.add_argument("key"); p.add_argument("output", type=Path)
    p = sub.add_parser("stop"); p.add_argument("directory", type=Path)
    args = parser.parse_args()
    args.directory = args.directory.resolve()
    if args.cmd == "start": start(args.directory, args.wasm.resolve())
    elif args.cmd == "rpc":
        params = json.loads(args.params); c.check(isinstance(params, list), "params must be a JSON array")
        allowed = {"eth_chainId", "eth_getBalance", "eth_getTransactionCount", "eth_getTransactionByHash", "eth_getTransactionReceipt", "eth_getBlockByNumber", "eth_getBlockByHash", "eth_getCode", "eth_call", "eth_estimateGas", "eth_gasPrice", "chain_getBlock", "chain_getBlockHash", "chain_getHeader", "chain_getFinalizedHead", "state_getStorage", "state_getReadProof", "state_getRuntimeVersion", "state_call", "system_health"}
        c.check(args.method in allowed, "RPC method not allowed")
        node = node_for(args.directory); check_identity(node)
        result = node.raw_rpc(args.method, *params)
        print(json.dumps(result))
        c.check("result" in result, "RPC returned an error")
    elif args.cmd == "capture": capture(args.directory, args.destination.resolve(), args.minimum, args.key)
    elif args.cmd == "proof":
        node = node_for(args.directory); check_identity(node)
        proof = node.raw_rpc("state_getReadProof", [args.key], args.block_hash)
        c.check(proof.get("result", {}).get("at") == args.block_hash, "proof at mismatch")
        c.check(not args.output.exists(), "proof output already exists")
        write_json(args.output, {"key": args.key, **proof})
        digest = hashlib.sha256(args.output.read_bytes()).hexdigest()
        print(json.dumps({"output": str(args.output), "sha256": digest, "verified": False}))
    else:
        node = node_for(args.directory)
        print(command("stop", node.name))

if __name__ == "__main__": main()
