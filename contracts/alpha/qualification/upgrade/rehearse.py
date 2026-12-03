# /// script
# requires-python = ">=3.11"
# dependencies = ["substrate-interface==1.7.11", "eth-account==0.13.7"]
# ///
"""One fixed local 497->498 rehearsal. No network URL, keys or call bytes accepted."""

import argparse
import hashlib
import json
import secrets
import subprocess
import time
from pathlib import Path
from substrateinterface import SubstrateInterface, Keypair
from eth_account import Account
from eth_utils import keccak, to_checksum_address

SOCK = Path("/var/run/docker.sock")
if not SOCK.is_socket():
    SOCK = Path.home() / ".docker/run/docker.sock"
D = ["docker", "--host", "unix://" + str(SOCK)]
NAME = "ranvier-upgrade-" + secrets.token_hex(6)
IMAGE = "sha256:fbe5ff50a1e9ced01aaa39f53d9e4661612c333469caad6fe12717df15d29422"
REF = "ghcr.io/raofoundation/subtensor-localnet@" + IMAGE
GEN = "0xadb1256e19823c545dc314dce1715579de535a370c03e7c886593ecdb39932ea"
CODE = {
    497: "0x1ef826aebed0d77300b7da09d4e3b23ad507317d72c8c01d827537643dbf2c15",
    498: "0x40d46b2ecf0242659b043822302ba9a9932ef7839bf65ef349706747c911121d",
}
# Public dev identities only. All signed submissions are gated on guard().
ALITH = Account.from_key(
    "0x5fb92d6e98884f76de468fa3f6278f8807c48bebc13595d45af5bdc4da702133"
)
ALICE = Keypair.create_from_uri("//Alice")


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def req(method, params):
    payload = dict(jsonrpc="2.0", id=1, method=method, params=params)
    cmd = D + [
        "exec",
        "-i",
        NAME,
        "curl",
        "-fsS",
        "--max-time",
        "60",
        "-H",
        "content-type: application/json",
        "--data",
        "@-",
        "http://127.0.0.1:9944",
    ]
    return json.loads(
        subprocess.check_output(cmd, input=json.dumps(payload), text=True)
    )


def rpc(method, *params):
    result = req(method, params)
    require("result" in result, (method, result.get("error")))
    return result["result"]


def guard(version):
    (i,) = json.loads(subprocess.check_output(D + ["inspect", NAME]))
    require(
        i["HostConfig"]["NetworkMode"] == "none"
        and not i["NetworkSettings"]["Ports"]
        and i["Image"] == IMAGE,
        "container identity or network",
    )
    require(
        rpc("system_health")["peers"] == 0
        and rpc("chain_getBlockHash", 0) == GEN
        and rpc("eth_chainId") == "0x2a",
        "not our isolated development chain",
    )
    h = rpc("chain_getFinalizedHead")
    require(
        rpc("state_getRuntimeVersion", h)["specVersion"] == version
        and rpc("state_getStorageHash", "0x3a636f6465", h) == CODE[version],
        ("wrong runtime", h),
    )
    return h


class LocalSubstrate(SubstrateInterface):
    def rpc_request(self, method, params, result_handler=None):
        require(
            method.startswith(("state_", "chain_get", "system_", "rpc_methods"))
            and not result_handler,
            method,
        )
        return req(method, params)


ss = LocalSubstrate(url="isolated-container", auto_discover=False, ss58_format=42)


def inspect(v):
    h = guard(v)
    key = ss.query("Sudo", "Key", block_hash=h).value
    print("sudo:", key, "expected:", ALICE.ss58_address, flush=True)
    require(key == ALICE.ss58_address, "sudo origin is not public dev Alice")

    return h


def tx(to, payload, version):
    guard(version)
    nonce = int(rpc("eth_getTransactionCount", ALITH.address, "latest"), 16)
    fields = dict(
        chainId=42,
        nonce=nonce,
        gas=2_000_000,
        gasPrice=20_000_000_000,
        data=payload,
        value=0,
    )
    if to:
        fields["to"] = to
    raw = ALITH.sign_transaction(fields).raw_transaction
    t = rpc("eth_sendRawTransaction", "0x" + raw.hex())
    block = rpc("engine_createBlock", False, True, None)["hash"]
    end = time.monotonic() + 10
    while time.monotonic() < end:
        receipt = rpc("eth_getTransactionReceipt", t)
        if receipt:
            break
    require(receipt and receipt["status"] == "0x1", ("EVM receipt", receipt))
    return {
        "tx": t,
        "substrate_block": block,
        "evm_block": receipt["blockHash"],
        "contract": receipt.get("contractAddress"),
        "height": int(receipt["blockNumber"], 16),
        "gas": int(receipt["gasUsed"], 16),
    }


def snap(addr, version):
    h = guard(version)
    height = rpc("chain_getHeader", h)["number"]
    evm = rpc("eth_getBlockByNumber", height, False)["hash"]
    anchor = {"blockHash": evm, "requireCanonical": True}
    slots = [rpc("eth_getStorageAt", addr, hex(i), anchor) for i in range(4)]
    methods = {}
    for sig in [
        "pending()",
        "unpaid()",
        "represented()",
        "deposit()",
        "finalize()",
        "claim()",
        "freeze()",
        "frozen()",
        "deadline()",
    ]:
        args = {"to": addr, "data": "0x" + keccak(text=sig)[:4].hex()}
        row = req("eth_call", [args, anchor])
        methods[sig] = row.get("result") if "result" in row else row["error"]
    for sig in ["deposit()", "finalize()", "claim()"]:
        require(
            methods[sig]["data"]
            == "0x" + keccak(text="NoAuthenticatedGuard()")[:4].hex(),
            (sig, methods[sig]),
        )
    bytecode = rpc("eth_getCode", addr, anchor)
    require(len(bytecode) > 2, "no contract code")
    for sig, owner, units in [
        ("pending()", 0xA1, 7),
        ("unpaid()", 0xB2, 3),
        ("represented()", 0xA1, 5),
    ]:
        require(
            bytes.fromhex(methods[sig][2:])
            == owner.to_bytes(32, "big") + units.to_bytes(32, "big"),
            (sig, methods[sig]),
        )
    return dict(
        spec=version,
        code_hash=CODE[version],
        substrate_block=h,
        evm_block=evm,
        height=height,
        contract_code_keccak="0x" + keccak(hexstr=bytecode).hex(),
        slots=slots,
        methods=methods,
    )


def change(wasm):
    h = inspect(497)
    raw = wasm.read_bytes()
    require(
        "0x" + hashlib.blake2b(raw, digest_size=32).hexdigest() == CODE[498],
        "wrong upgrade bytes",
    )
    setcode = ss.compose_call(
        "System", "set_code", {"code": "0x" + raw.hex()}, block_hash=h
    )
    sudo = ss.compose_call("Sudo", "sudo", {"call": setcode}, block_hash=h)
    xt = ss.create_signed_extrinsic(call=sudo, keypair=ALICE, nonce=0)
    guard(497)
    t = rpc("author_submitExtrinsic", str(xt.data))
    block = rpc("engine_createBlock", False, True, None)["hash"]
    print("sudo submission", t, block, flush=True)
    blockdata = rpc("chain_getBlock", block)["block"]
    hashes = [
        "0x" + hashlib.blake2b(bytes.fromhex(x[2:]), digest_size=32).hexdigest()
        for x in blockdata["extrinsics"]
    ]
    require(t in hashes, "sudo not included")
    return dict(
        tx=t,
        block=block,
        included_index=hashes.index(t),
        runtime=rpc("state_getRuntimeVersion", block)["specVersion"],
        code=rpc("state_getStorageHash", "0x3a636f6465", block),
    )


def run(wasm497, wasm498, init):
    guard(497)
    e0 = rpc("eth_getBlockByNumber", "0x0", False)["hash"]
    deploy = tx(None, "0x" + init + e0[2:], 497)
    address = to_checksum_address(deploy["contract"])
    before = snap(address, 497)
    upgrade = change(wasm498)
    require(upgrade["runtime"] == 498 and upgrade["code"] == CODE[498], upgrade)
    guard(498)
    # The upgrade block was authored using 497; qualify a child of it.
    child = rpc("engine_createBlock", True, True, None)["hash"]
    require(
        rpc("chain_getHeader", child)["parentHash"] == upgrade["block"],
        "unexpected successor",
    )
    after = snap(address, 498)
    require(
        after["substrate_block"] == child
        and after["slots"] == before["slots"]
        and after["contract_code_keccak"] == before["contract_code_keccak"],
        "storage/code divergence",
    )
    require(
        after["methods"]["freeze()"] == "0x"
        and before["methods"]["freeze()"]["data"]
        == "0x" + keccak(text="NotDue()")[:4].hex(),
        "deadline did not become due",
    )
    activation = tx(address, "0x" + keccak(text="freeze()")[:4].hex(), 498)
    frozen = snap(address, 498)
    require(
        frozen["slots"][:3] == before["slots"][:3] and int(frozen["slots"][3], 16) == 1,
        "terminal storage",
    )
    require(
        frozen["methods"]["freeze()"]["data"]
        == "0x" + keccak(text="NotDue()")[:4].hex(),
        "repeat activation not refused",
    )
    # Extract the dispatch outcome, not just inclusion of the signed extrinsic.
    events = ss.get_events(block_hash=upgrade["block"])
    events = [
        e.value["event"] for e in events if e.extrinsic_idx == upgrade["included_index"]
    ]
    require(
        any(
            e["module_id"] == "Sudo"
            and e["event_id"] == "Sudid"
            and set(e["attributes"]["sudo_result"]) == {"Ok"}
            for e in events
        ),
        ("sudo dispatch failed", events),
    )
    require(
        any(
            e["module_id"] == "System" and e["event_id"] == "CodeUpdated"
            for e in events
        ),
        "no CodeUpdated event",
    )
    return dict(
        scope="Unfunded storage fixture on an isolated manual-seal node. No native stake, authenticated guard or finality proof.",
        image=REF,
        genesis=GEN,
        sha256={
            v: hashlib.sha256(p.read_bytes()).hexdigest()
            for v, p in [(497, wasm497), (498, wasm498)]
        },
        deployment=deploy,
        before=before,
        upgrade=upgrade,
        upgrade_events=events,
        after=after,
        activation=activation,
        frozen=frozen,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("wasm497", "wasm498", "solc", "output"):
        parser.add_argument("--" + arg, type=Path, required=True)
    a = parser.parse_args()
    require(not a.output.exists(), "choose a fresh output path")
    for v, p in [(497, a.wasm497), (498, a.wasm498)]:
        require(
            "0x" + hashlib.blake2b(p.read_bytes(), digest_size=32).hexdigest()
            == CODE[v],
            ("wrong wasm", v),
        )
    solc = str(a.solc.resolve())
    require(
        "Version: 0.8.30+commit.73712a01"
        in subprocess.check_output([solc, "--version"], text=True),
        "solc version",
    )
    src = Path(__file__).resolve().with_name("UnfundedRights.sol")
    compiled = subprocess.check_output(
        [solc, "--evm-version", "paris", "--combined-json", "bin", src.name],
        cwd=src.parent,
        text=True,
    )
    init = json.loads(compiled)["contracts"]["UnfundedRights.sol:UnfundedRights"]["bin"]
    cid = subprocess.check_output(
        D
        + [
            "run",
            "-d",
            "--name",
            NAME,
            "--pull=never",
            "--network",
            "none",
            "--no-healthcheck",
            "--read-only",
            "--tmpfs",
            "/tmp:size=512m",
            "--memory=2g",
            "--cpus=2",
            "--pids-limit=256",
            "-v",
            str(a.wasm497.resolve()) + ":/qual/v497.wasm:ro",
            "-e",
            "SUBTENSOR_LOCALNET_RUNTIME_WASM=/qual/v497.wasm",
            "--entrypoint",
            "/target/non-fast-runtime/release/node-subtensor",
            REF,
            "--dev",
            "--base-path",
            "/tmp/qual-chain",
            "--rpc-methods",
            "unsafe",
            "--rpc-max-request-size",
            "16",
            "--sealing",
            "manual",
            "--no-mdns",
            "--no-telemetry",
            "--no-prometheus",
        ],
        text=True,
    ).strip()
    try:
        end = time.monotonic() + 90
        while True:
            try:
                rpc("system_health")
                break
            except subprocess.CalledProcessError:
                if time.monotonic() > end:
                    raise
                time.sleep(0.5)
        report = run(a.wasm497, a.wasm498, init)
        with a.output.open("x") as f:
            f.write(json.dumps(report, indent=2) + "\n")
        print(
            "PASS: isolated 497->498; three unfunded rights unchanged, terminal flag set.",
            flush=True,
        )
    finally:
        subprocess.run(D + ["rm", "-f", cid], check=True)


if __name__ == "__main__":
    main()
