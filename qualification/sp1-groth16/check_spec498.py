"""Replay the SP1 fixture through read-only RPC in a pinned, isolated local node."""

import json
import shutil
import subprocess
import sys
import tempfile
from hashlib import sha256
from pathlib import Path

from fetch_inputs import FILES

HERE = Path(__file__).resolve().parent
IMAGE = "sha256:fbe5ff50a1e9ced01aaa39f53d9e4661612c333469caad6fe12717df15d29422"
GENESIS = "0x3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650"
EVM_BLOCK = {"blockHash": "0x81327987f57b71253d7a5807c018344a8b4c9ff797ed71716d7f4502084e0212", "requireCanonical": True}
WASM = "0x40d46b2ecf0242659b043822302ba9a9932ef7839bf65ef349706747c911121d"
VERIFIER = "0x0000000000000000000000000000000000014980"
METER = "0x0000000000000000000000000000000000014981"


def run(*args, cwd=HERE):
    return subprocess.check_output(args, text=True, cwd=cwd).strip()


def expect(label, actual, expected):
    if actual != expected:
        raise SystemExit(f"{label}: expected {expected!r}, got {actual!r}")


def bytecode(project, name, contract, expected_hash):
    code = json.loads((project / "out" / name / f"{contract}.json").read_text())["deployedBytecode"]["object"]
    expect(contract, run("cast", "keccak", code), expected_hash)
    return {"code": code}


def build(project):
    shutil.copy(HERE / "foundry.toml", project)
    for _, name, digest in FILES:
        data = (HERE / "inputs" / name).read_bytes()
        expect(name, sha256(data).hexdigest(), digest)
        if name.endswith("Groth16Verifier.sol"):
            old = b"uint256 constant PRECOMPILE_ADD = 0x06;"
            expect("ECADD constant count", data.count(old), 1)
            data = data.replace(old, b"uint256 constant PRECOMPILE_ADD = 0x09;")
        dest = project / "inputs" / name
        dest.parent.mkdir(exist_ok=True, parents=True)
        dest.write_bytes(data)
    (project / "test").mkdir()
    shutil.copy(HERE / "test/CallMeter.sol", project / "test")
    run("forge", "build", "--offline", "--quiet", cwd=project)
    return {
        VERIFIER: bytecode(project, "SP1VerifierGroth16.sol", "SP1Verifier", "0x15d7660480242b0bbf155e1a250f2e697c2f89613c3bedbee2d04c24a5dfb90e"),
        METER: bytecode(project, "CallMeter.sol", "CallMeter", "0x49abac804915004ea9f5a9b6e7d2492f080b53e24b89247e8fa8c56475b98c16"),
    }


def replay(container, codes):
    def rpc(method, *params):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        return json.loads(run("docker", "exec", container, "curl", "-q", "--noproxy", "*", "-fsS", "--max-time", "10", "-H", "Content-Type:application/json", "--data", body, "http://127.0.0.1:9944"))

    def call(to, data):
        return rpc("eth_call", {"to": to, "gas": "0xf4240", "data": data}, EVM_BLOCK, codes)

    expect("peers", rpc("system_health")["result"]["peers"], 0)
    expect("genesis", rpc("chain_getBlockHash", 0)["result"], GENESIS)
    expect("runtime", rpc("state_getRuntimeVersion", GENESIS)["result"]["specVersion"], 498)
    expect(":code", rpc("state_getStorageHash", "0x3a636f6465", GENESIS)["result"], WASM)
    expect("chain ID", rpc("eth_chainId")["result"], "0x2a")
    expect("EVM genesis", rpc("eth_getBlockByNumber", "0x0", False)["result"]["hash"], EVM_BLOCK["blockHash"])
    for address in codes:
        expect("pre-call code", rpc("eth_getCode", address, EVM_BLOCK)["result"], "0x")

    version = call(VERIFIER, run("cast", "sig", "VERSION()"))["result"]
    expect("VERSION()", version, run("cast", "abi-encode", "f(string)", "v6.0.0"))
    fixture = json.loads((HERE / "inputs/groth16-fixture.json").read_text())
    key, values, proof = (fixture[k] for k in ("vkey", "publicValues", "proof"))

    def calldata(k, v):
        return run("cast", "calldata", "verifyProof(bytes32,bytes,bytes)", k, v, proof)

    def flip_last_bit(value):
        return value[:-1] + format(int(value[-1], 16) ^ 1, "x")

    valid = calldata(key, values)
    expect("genuine proof", call(VERIFIER, valid)["result"], "0x")
    for label, changed in [("public values", calldata(key, flip_last_bit(values))), ("program key", calldata(flip_last_bit(key), values))]:
        expect(label, call(VERIFIER, changed)["error"]["data"], run("cast", "sig", "ProofInvalid()"))
    measured = call(METER, run("cast", "calldata", "measure(address,bytes)", VERIFIER, valid))["result"]
    for address in codes:
        expect("post-call code", rpc("eth_getCode", address, EVM_BLOCK)["result"], "0x")
    print(f"spec 498: genuine fixture verified; changed values and key rejected; staticcall gas delta: {int(measured, 16)}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 check_spec498.py ISOLATED_DOCKER_CONTAINER")
    node, = json.loads(run("docker", "container", "inspect", "--", sys.argv[1]))
    expect("image", node["Config"]["Image"].split("@")[-1], IMAGE)
    expect("network mode", node["HostConfig"]["NetworkMode"], "none")
    expect("published ports", node["NetworkSettings"]["Ports"], {})
    with tempfile.TemporaryDirectory() as tmp:
        replay(node["Id"], build(Path(tmp)))
