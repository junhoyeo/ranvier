# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
"""Run disposable TAO precision cases. No RPC URL, wallet or chain selector."""

import argparse
import hashlib
import json
import secrets
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from eth_abi import decode, encode
from eth_account import Account
from eth_utils import keccak

IMAGE = "ghcr.io/raofoundation/subtensor-localnet@sha256:fbe5ff50a1e9ced01aaa39f53d9e4661612c333469caad6fe12717df15d29422"
BINARY = "/target/non-fast-runtime/release/node-subtensor"
SHA256 = "7521dae347c93a9d380c9216afc260ff7a272afd10331f734305c9eb95f04f1e"
CODE_HASH = "0x40d46b2ecf0242659b043822302ba9a9932ef7839bf65ef349706747c911121d"
# Public Frontier development fixture Alith, not a wallet read from the environment.
ALITH = Account.from_key(
    "0x5fb92d6e98884f76de468fa3f6278f8807c48bebc13595d45af5bdc4da702133"
)
MAPPING = "0x000000000000000000000000000000000000080C"
ROOT = Path(__file__).resolve().parents[1]
# Do not follow a remote Docker context or DOCKER_HOST on an operator's machine.
SOCKET = Path("/var/run/docker.sock")
if not SOCKET.is_socket():
    SOCKET = Path.home() / ".docker/run/docker.sock"
DOCKER = ["docker", "--host", f"unix://{SOCKET}"]


def check(condition, why):
    if not condition:
        raise ValueError(why)


def run(args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def data(sig, *args):
    types = sig.split("(")[1][:-1].split(",") if args else []
    return "0x" + (keccak(text=sig)[:4] + encode(types, args)).hex()


class Node:
    def __init__(self, name):
        self.name = name
        self.ready = False
        self.rows = []

    def batch(self, calls):
        body = [
            {"jsonrpc": "2.0", "id": i, "method": method, "params": params}
            for i, (method, params) in enumerate(calls)
        ]
        raw = run(
            [
                *DOCKER,
                "exec",
                "-i",
                self.name,
                "curl",
                "-fsS",
                "--max-time",
                "15",
                "-H",
                "Content-Type:application/json",
                "--data",
                "@-",
                "http://127.0.0.1:9944",
            ],
            input=json.dumps(body),
        )
        return sorted(json.loads(raw), key=lambda item: item["id"])

    def rpc(self, method, *args):
        (row,) = self.batch([(method, list(args))])
        check("result" in row, row)
        return row["result"]

    def tx(self, to, payload, success, label, value=0):
        check(self.ready, "unverified local runtime")
        request = {
            "from": ALITH.address,
            "data": payload,
            "value": hex(value),
            "gas": hex(10_000_000),
        }
        if to:
            request["to"] = to
        nonce = int(self.rpc("eth_getTransactionCount", ALITH.address, "latest"), 16)
        tx = dict(
            chainId=42,
            nonce=nonce,
            gas=10_000_000,
            gasPrice=20_000_000_000,
            data=payload,
            value=value,
        )
        if to:
            tx["to"] = to
        raw = ALITH.sign_transaction(tx).raw_transaction
        tx_hash = self.rpc("eth_sendRawTransaction", "0x" + raw.hex())
        block = self.rpc("engine_createBlock", False, True, None)
        for _ in range(100):
            receipt = self.rpc("eth_getTransactionReceipt", tx_hash)
            if receipt:
                break
            time.sleep(0.1)
        check(receipt is not None, (label, "missing receipt", tx_hash, block))
        self.rows.append(
            dict(
                label=label,
                substrate_block=block["hash"],
                tx=tx_hash,
                status=receipt["status"],
                gas=int(receipt["gasUsed"], 16),
                evm_block=receipt["blockHash"],
                input_value=value,
            )
        )
        if int(receipt["status"], 16) != int(success):
            simulation = self.batch(
                [("eth_call", [request, hex(int(receipt["blockNumber"], 16) - 1)])]
            )
            raise ValueError((label, receipt, simulation))
        return receipt

    def get(self, to, sig, args, types):
        value = self.rpc("eth_call", {"to": to, "data": data(sig, *args)}, "latest")
        return decode(types, bytes.fromhex(value[2:]))


def cases(node, evm, report):
    from eth_utils import to_checksum_address

    artifact = json.loads((ROOT / "out/TaoFixture.sol/TaoFixture.json").read_text())
    bytecode = artifact["bytecode"]["object"]
    report["creation_bytecode_sha256"] = hashlib.sha256(
        bytes.fromhex(bytecode[2:])
    ).hexdigest()
    receipt = node.tx(None, bytecode + evm[2:], True, "deploy")
    vault = to_checksum_address(receipt["contractAddress"])
    probe = to_checksum_address(node.get(vault, "PROBE()", (), ["address"])[0])
    recipient = to_checksum_address(node.get(vault, "RECIPIENT()", (), ["address"])[0])
    accounts = {
        name: node.get(MAPPING, "addressMapping(address)", (addr,), ["bytes32"])[0]
        for name, addr in (
            ("vault", vault),
            ("probe", probe),
            ("recipient", recipient),
            ("driver", ALITH.address),
        )
    }
    report.update(
        vault=vault, probe=probe, recipient=recipient, native_accounts=accounts
    )

    def snapshot():
        state = {
            name + "_rao": node.get(
                "0x000000000000000000000000000000000000080e",
                "getFreeBalance(bytes32)",
                (cold,),
                ["uint256"],
            )[0]
            for name, cold in accounts.items()
        }
        for addr, sig, key in (
            (vault, "book()", "book"),
            (vault, "nextReturn()", "next_return"),
            (vault, "count()", "count"),
            (probe, "observedValue()", "solidity_value"),
        ):
            state[key] = node.get(addr, sig, (), ["uint256"])[0]
        state["deposits"] = [
            node.get(vault, "deposits(uint256)", (i,), ["uint64"])[0]
            for i in range(state["count"])
        ]
        return state

    def tx(target, payload, success, label, value=0, expected_error=None):
        before = snapshot()
        if expected_error:
            (simulation,) = node.batch(
                [
                    (
                        "eth_call",
                        [
                            {
                                "from": ALITH.address,
                                "to": target,
                                "data": payload,
                                "value": hex(value),
                            },
                            "latest",
                        ],
                    )
                ]
            )
            check(
                simulation.get("error", {}).get("data") == data(expected_error),
                (label, simulation),
            )
        receipt = node.tx(target, payload, success, label, value)
        if expected_error:
            node.rows[-1]["parent_simulation_error"] = expected_error
        after = snapshot()
        node.rows[-1].update(before=before, after=after)
        # Do not substitute the Ethereum receipt's gas product for a native balance delta.
        # Report the residual separately; it is not Ranvier revenue or an L2 gas measurement.
        residual = (
            before["driver_rao"]
            - after["driver_rao"]
            - (value // 10**9 if success else 0)
        )
        check(residual > 0, (label, before, after))
        node.rows[-1].update(
            driver_nonprincipal_delta_rao=residual,
            receipt_gas_price_wei=int(receipt["effectiveGasPrice"], 16),
        )
        signed = node.rpc("eth_getTransactionByHash", receipt["transactionHash"])
        check(int(signed["value"], 16) == value, signed)
        if not success:
            check(
                all(after[k] == v for k, v in before.items() if k != "driver_rao"),
                label,
            )
        return before, after

    for value in (200_000 * 10**9, 200_000 * 10**9 + 1):
        before, after = tx(
            probe, data("probe()"), True, "measure outer VALUE and native credit", value
        )
        check(
            after["probe_rao"] - before["probe_rao"] == value // 10**9
            and after["solidity_value"] == value,
            after,
        )
    for value in (0, 1, 100_000 * 10**9 + 1):
        tx(
            vault,
            data("enqueue()"),
            False,
            "reject zero or fractional rao",
            value,
            "InexactValue()",
        )
    for i, rao in enumerate((100_000, 100_001)):
        before, after = tx(
            vault, data("enqueue()"), True, "append exact native deposit", rao * 10**9
        )
        check(
            after["vault_rao"] == before["vault_rao"] + rao
            and after["book"] == after["vault_rao"]
            and after["deposits"] == before["deposits"] + [rao],
            after,
        )
    tx(
        vault,
        data("returnTestOnly(uint256)", 1),
        False,
        "reject out-of-order test return",
    )
    tx(
        vault,
        data("rollbackTestOnly(uint256)", 0),
        False,
        "outer revert after native payment and cursor advance",
        expected_error="AfterExactReturn()",
    )
    for i, rao in enumerate((100_000, 100_001)):
        before, after = tx(
            vault,
            data("returnTestOnly(uint256)", i),
            True,
            "pay only FIFO input to fixed test recipient",
        )
        check(
            after["vault_rao"] + rao == before["vault_rao"]
            and after["recipient_rao"] == before["recipient_rao"] + rao
            and after["book"] == after["vault_rao"]
            and after["next_return"] == i + 1
            and after["deposits"] == [100_000, 100_001],
            after,
        )
    tx(vault, data("returnTestOnly(uint256)", 1), False, "reject replay")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("wasm", type=Path)
    ap.add_argument("report", type=Path)
    args = ap.parse_args()
    wasm = args.wasm.resolve()
    check(hashlib.sha256(wasm.read_bytes()).hexdigest() == SHA256, "wrong Wasm")
    check(not args.report.exists(), "use a new report path")
    check(shutil.disk_usage(ROOT).free > 11 * 1024**3, "requires more than 11 GiB free")
    node = Node("ranvier-native-" + secrets.token_hex(6))
    report = dict(image=IMAGE, release_sha256=SHA256, transactions=node.rows)
    docker = [
        *DOCKER,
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
        BINARY,
    ]
    started = False
    try:
        with tempfile.TemporaryDirectory() as tmp:
            spec = json.loads(
                run(
                    docker
                    + [
                        "-v",
                        f"{wasm}:/qual/runtime.wasm:ro",
                        "-e",
                        "SUBTENSOR_LOCALNET_RUNTIME_WASM=/qual/runtime.wasm",
                        IMAGE,
                        "build-spec",
                        "--chain",
                        "dev",
                        "--raw",
                        "--disable-default-bootnode",
                    ]
                )
            )
            top = spec["genesis"]["raw"]["top"]
            check(
                hashlib.sha256(bytes.fromhex(top["0x3a636f6465"][2:])).hexdigest()
                == SHA256,
                "spec code mismatch",
            )
            check(
                not spec["bootNodes"] and not spec["codeSubstitutes"],
                "unexpected overrides",
            )
            path = Path(tmp) / "qual.json"
            path.write_text(json.dumps(spec))
            run(
                docker
                + [
                    "-d",
                    "--name",
                    node.name,
                    "-v",
                    f"{path}:/qual.json:ro",
                    IMAGE,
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
                    check(
                        subprocess.run(
                            [*DOCKER, "inspect", node.name],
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
            check(
                code == CODE_HASH
                and node.rpc("eth_chainId") == "0x2a"
                and version == 498
                and node.rpc("system_health")["peers"] == 0,
                "identity mismatch",
            )
            check(node.rpc("chain_getBlockHash") == genesis, "not fresh genesis")
            report.update(
                substrate_genesis=genesis,
                evm_genesis=evm,
                spec_version=version,
                code_hash=code,
                chain_id=42,
                peers=0,
            )
            node.ready = True
            cases(node, evm, report)
            report["outcome"] = "pass"
    except Exception as exc:
        report.update(outcome="failed", error=str(exc))
        raise
    finally:
        if started:
            subprocess.run([*DOCKER, "stop", node.name], check=False)
        args.report.write_text(
            json.dumps(report, indent=2, default=lambda b: "0x" + b.hex()) + "\n"
        )


if __name__ == "__main__":
    main()
