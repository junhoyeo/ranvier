# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
"""Run disposable StakingV2 conformance cases. No RPC URL, wallet or chain selector."""

import argparse
import hashlib
import json
import secrets
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import xxhash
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
OWNER = bytes.fromhex(
    "a02a00e549cb104f710d3fe6f2f83e91524d2a40c4ed831658a120883077f9a9"
)
HOT = bytes(32)
BEN = (0xBEEF).to_bytes(32, "big")
N = (1).to_bytes(2, "little")
STAKING = "0x0000000000000000000000000000000000000805"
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


def twox(s):
    return b"".join(
        xxhash.xxh64(s.encode(), seed=i).intdigest().to_bytes(8, "little")
        for i in (0, 1)
    )


def key(name, suffix):
    return "0x" + (twox("SubtensorModule") + twox(name) + suffix).hex()


def blake_concat(key_bytes):
    return hashlib.blake2b(key_bytes, digest_size=16).digest() + key_bytes


def share_key(cold):
    return key("AlphaV2", blake_concat(HOT) + blake_concat(cold) + N)


def safe_float(shares):
    exponent = 0
    while shares <= 10**20:
        shares *= 10
        exponent -= 1
    return (
        "0x"
        + (
            shares.to_bytes(16, "little") + exponent.to_bytes(8, "little", signed=True)
        ).hex()
    )


def seed(spec, shifted, epoch=False):
    # Keep the single genesis pool's 10^9 shares. Split between its original holder,
    # the disposable EVM owner, and an already-staked native recipient. No wallet storage.
    top = spec["genesis"]["raw"]["top"]
    check(
        top[share_key(HOT)] == safe_float(10**9),
        "unexpected development share encoding",
    )
    for cold, shares in [(HOT, 300_000_000), (OWNER, 500_000_000), (BEN, 200_000_000)]:
        top[share_key(cold)] = safe_float(shares)
        top[key("StakingHotkeys", blake_concat(cold))] = "0x04" + HOT.hex()
    top[key("SubtokenEnabled", N)] = "0x01"
    if epoch:
        # Start emission eligibility and schedule an epoch at 6. Do not initialize
        # pending dividends, accrued emissions, or any stake differently from baseline.
        def le(n, size=8):
            return n.to_bytes(size, "little")

        top[key("FirstEmissionBlockNumber", N)] = "0x" + le(1).hex()
        top[key("SubnetState", N)] = "0x01"  # Started
        # The registered owner hotkey is immune from miner incentives: only
        # pro-rata validator dividends revalue this pool during the epoch.
        top[key("SubnetOwnerHotkey", N)] = "0x" + HOT.hex()
        top[key("SubnetEpochConsensus", N)] = (
            "0x01"  # stake-proportional Null dividends
        )
        top[key("PendingEpochAt", N)] = "0x" + le(6).hex()
        # Separate pool appreciation from minting new shares to the subnet owner or delegate.
        half = ((1 << 64) - 1) // 2
        top[key("SubnetEmissionWeights", N)] = (
            "0x14" + b"".join(le(x) for x in (0, 0, 0, half, half + 1)).hex()
        )
        top[key("Delegates", blake_concat(HOT))] = "0x0000"
    if shifted:
        # Model a change of pool value without a change of shares, not an executed epoch.
        for name, suffix in [
            ("TotalHotkeyAlpha", blake_concat(HOT) + N),
            ("TotalAlphaStaked", N),
            ("SubnetAlphaOut", N),
        ]:
            k = key(name, suffix)
            check(
                top[k] == "0x" + (10**9).to_bytes(8, "little").hex(),
                f"unexpected {name}",
            )
            top[k] = "0x" + (1_000_000_004).to_bytes(8, "little").hex()
    check(
        not spec["bootNodes"] and not spec["codeSubstitutes"],
        "unexpected peer or runtime override",
    )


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

    def tx(self, to, payload, success, label, expected_revert=None):
        check(self.ready, "unverified local runtime")
        request = {"from": ALITH.address, "data": payload, "gas": hex(10_000_000)}
        if to:
            request["to"] = to
        details = None
        if expected_revert:
            (simulation,) = self.batch([("eth_call", [request, "latest"])])
            details = simulation.get("error", {}).get("data", "")
            check(
                details.startswith(expected_revert), (label, "wrong revert", simulation)
            )
        nonce = int(self.rpc("eth_getTransactionCount", ALITH.address, "latest"), 16)
        tx = dict(
            chainId=42,
            nonce=nonce,
            gas=10_000_000,
            gasPrice=20_000_000_000,
            data=payload,
            value=0,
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
                simulated_revert=details,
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

    def state(self, vault, vcold):
        calls = []

        def get(name, to, sig, args, types):
            calls.append(
                (
                    name,
                    ("eth_call", [{"to": to, "data": data(sig, *args)}, "latest"]),
                    types,
                )
            )

        for name, cold in [
            ("owner", OWNER),
            ("vault", vcold),
            ("recipient", BEN),
            ("other", HOT),
        ]:
            get(
                name,
                STAKING,
                "getStake(bytes32,bytes32,uint256)",
                (HOT, cold, 1),
                ["uint256"],
            )
            calls.append(
                (name + "_shares", ("state_getStorage", [share_key(cold)]), None)
            )
        calls.append(
            (
                "pool_shares",
                (
                    "state_getStorage",
                    [key("TotalHotkeySharesV2", blake_concat(HOT) + N)],
                ),
                None,
            )
        )
        for name, sig, args, types in [
            ("pool", "getTotalAlphaStaked(bytes32,uint256)", (HOT, 1), ["uint256"]),
            (
                "allowance",
                "allowance(address,address,uint256)",
                (ALITH.address, vault, 1),
                ["uint256"],
            ),
            ("reject_locked", "getRejectLockedAlpha(bytes32)", (vcold,), ["bool"]),
            (
                "vault_lock",
                "getColdkeyLock(bytes32,uint256)",
                (vcold, 1),
                ["bool", "bytes32", "uint256", "uint128", "bool"],
            ),
            (
                "collateral",
                "getColdkeyCollateral(uint16,bytes32)",
                (1, vcold),
                ["uint64", "bytes32[]"],
            ),
        ]:
            get(name, STAKING, sig, args, types)
        get("book", vault, "book()", (), ["uint256"])
        get("count", vault, "count()", (), ["uint256"])
        for i in range(4):
            get("exit" + str(i), vault, "exits(uint256)", (i,), ["uint64", "bool"])
        values = self.batch([call for _, call, _ in calls])
        state = {}
        for (name, _, types), result in zip(calls, values):
            v = result["result"]
            if types:
                tup = decode(types, bytes.fromhex(v[2:]))
                v = tup[0] if len(tup) == 1 else tup
            state[name] = v
        return state


def epoch_case(node, vault, vcold, rows):
    def observe():
        # All reads occur without concurrent sealing or another producer.
        head = node.rpc("chain_getBlockHash")
        height = int(node.rpc("chain_getHeader", head)["number"], 16)
        for _ in range(100):
            if int(node.rpc("eth_blockNumber"), 16) == height:
                break
            time.sleep(0.05)
        check(
            int(node.rpc("eth_blockNumber"), 16) == height,
            "Ethereum index behind sealed block",
        )
        state = node.state(vault, vcold)
        counters = {}
        for name, suffix in [
            ("SubnetEpochIndex", N),
            ("LastEpochBlock", N),
            ("SubnetAlphaOutEmission", N),
            ("PendingValidatorEmission", N),
            ("AlphaDividendsPerSubnet", N + blake_concat(HOT)),
        ]:
            raw = node.rpc("state_getStorage", key(name, suffix), head)
            counters[name] = (
                int.from_bytes(bytes.fromhex(raw[2:]), "little") if raw else 0
            )
        rows.append(
            dict(height=height, substrate_block=head, state=state, counters=counters)
        )
        return state, counters

    amount = 1_000_000
    node.tx(vault, data("pull(uint64,bool)", amount, False), True, "pull before epoch")
    initial, c0 = observe()
    check(initial["book"] == initial["vault"] == amount, initial)
    for _ in range(8):
        node.rpc("engine_createBlock", True, True, None)
        after, c1 = observe()
        if (
            c1["SubnetEpochIndex"] > c0["SubnetEpochIndex"]
            and c1["AlphaDividendsPerSubnet"] > 0
            and after["pool"] > initial["pool"]
        ):
            break
    check(
        c1["SubnetEpochIndex"] > c0["SubnetEpochIndex"]
        and c1["AlphaDividendsPerSubnet"] > 0,
        "no observed epoch dividend to this hotkey",
    )
    check(
        c0["PendingValidatorEmission"] > 0
        and c1["PendingValidatorEmission"] == 0
        and c1["LastEpochBlock"] == rows[-1]["height"],
        "expected epoch to drain pending dividends",
    )
    check(
        after["pool"] - initial["pool"] == c1["AlphaDividendsPerSubnet"]
        and after["vault"] > initial["vault"],
        "appreciation does not match credited dividend",
    )
    for name in [
        "owner_shares",
        "vault_shares",
        "recipient_shares",
        "other_shares",
        "pool_shares",
        "allowance",
        "book",
        "count",
        "exit0",
    ]:
        check(after[name] == initial[name], ("changed before payout", name))
    node.tx(vault, data("pay(uint256,bool)", 0, False), True, "pay following epoch")
    paid, _ = observe()
    node.rows[-1].update(before=after, after=paid)
    check(
        after["vault"] - paid["vault"]
        == paid["recipient"] - after["recipient"]
        == amount,
        paid,
    )
    check(
        paid["book"] == 0
        and paid["exit0"] == (amount, True)
        and paid["allowance"] == after["allowance"],
        paid,
    )


def cases(node, genesis_evm, shifted, epoch_report=None):
    artifact = json.loads(
        (ROOT / "out/LocalPositionFixture.sol/LocalPositionFixture.json").read_text()
    )
    deploy = artifact["bytecode"]["object"] + genesis_evm[2:]
    receipt = node.tx(None, deploy, True, "deploy")
    from eth_utils import to_checksum_address

    vault = to_checksum_address(receipt["contractAddress"])
    (vcold,) = node.get(MAPPING, "addressMapping(address)", (vault,), ["bytes32"])
    (mapped,) = node.get(
        MAPPING, "addressMapping(address)", (ALITH.address,), ["bytes32"]
    )
    check(mapped == OWNER, "genesis fixture does not match native mapping")
    node.tx(
        STAKING,
        data(
            "approve(address,uint256,uint256)",
            vault,
            1,
            300_000_000 if shifted else 5_000_000,
        ),
        True,
        "approve",
    )
    initial = node.state(vault, vcold)
    check(
        initial["recipient"] > 0 and initial["other"] > 0 and initial["reject_locked"],
        initial,
    )
    if epoch_report is not None:
        epoch_case(node, vault, vcold, epoch_report)
        return vault
    forced = data("AfterExactMovement()")
    if shifted:
        # The quote does not move by exactly 100,000 at this share price. Assert a real
        # signed refusal (not just a call simulation), including native allowance rollback.
        check(
            initial["pool"] == 1_000_000_004, "wrong shifted denominator/value fixture"
        )
        node.tx(
            vault,
            data("pull(uint64,bool)", 100_000, False),
            False,
            "shifted exact delta refused",
            data("UnexpectedPositionChange()"),
        )
        after = node.state(vault, vcold)
        node.rows[-1].update(before=initial, after=after)
        check(initial == after, "shifted pull rollback mismatch")
        # One quarter of the shifted pool still represents exactly one quarter of its shares.
        amount = 250_000_001
        node.tx(
            vault,
            data("pull(uint64,bool)", amount, False),
            True,
            "shifted representable pull",
        )
        backed = node.state(vault, vcold)
        check(
            backed["vault"] == backed["book"] == amount
            and initial["owner"] - backed["owner"] == amount,
            backed,
        )
        node.rows[-1].update(before=after, after=backed)
        node.tx(
            vault,
            data("split(uint256,uint64)", 0, 100_000),
            True,
            "partition shifted claim",
        )
        before = node.state(vault, vcold)
        node.tx(
            vault,
            data("pay(uint256,bool)", 1, True),
            False,
            "shifted payout then outer revert",
            forced,
        )
        after = node.state(vault, vcold)
        node.rows[-1].update(before=before, after=after)
        check(before == after, "shifted payout rollback mismatch")
        node.tx(
            vault, data("pay(uint256,bool)", 1, False), True, "shifted exact payout"
        )
        paid = node.state(vault, vcold)
        node.rows[-1].update(before=after, after=paid)
        check(
            before["vault"] - paid["vault"]
            == paid["recipient"] - before["recipient"]
            == 100_000,
            paid,
        )
        check(
            paid["book"] == paid["vault"] == amount - 100_000
            and paid["exit1"] == (100_000, True)
            and paid["allowance"] == before["allowance"]
            and paid["other"] == before["other"],
            paid,
        )
        node.tx(
            vault,
            data("split(uint256,uint64)", 0, 100_001),
            True,
            "partition second shifted claim",
        )
        before = node.state(vault, vcold)
        node.tx(
            vault,
            data("pay(uint256,bool)", 2, False),
            True,
            "second shifted exact payout",
        )
        after = node.state(vault, vcold)
        node.rows[-1].update(before=before, after=after)
        check(
            before["vault"] - after["vault"]
            == after["recipient"] - before["recipient"]
            == 100_001,
            after,
        )
        check(
            after["vault"] == after["book"] == after["exit0"][0] == amount - 200_001
            and after["exit2"] == (100_001, True)
            and after["exit1"][1]
            and not after["exit0"][1],
            after,
        )
        return vault
    for label, pull, index_or_amount, rollback, ok, reason in [
        ("pull below floor", True, 99_999, False, False, None),
        ("pull at floor then outer revert", True, 100_000, True, False, forced),
        ("pull at floor", True, 100_000, False, True, None),
        ("pull above floor", True, 100_001, False, True, None),
        ("pay then outer revert", False, 0, True, False, forced),
        ("pay first", False, 0, False, True, None),
        ("reject replay", False, 0, False, False, None),
        ("pay second", False, 1, False, True, None),
    ]:
        before = node.state(vault, vcold)
        sig = "pull(uint64,bool)" if pull else "pay(uint256,bool)"
        node.tx(vault, data(sig, index_or_amount, rollback), ok, label, reason)
        after = node.state(vault, vcold)
        row = node.rows[-1]
        row.update(before=before, after=after)
        if not ok:
            check(before == after, (label, "rollback mismatch", row))
            continue
        amt = index_or_amount if pull else before["exit" + str(index_or_amount)][0]
        sign = 1 if pull else -1
        check(
            after["vault"] == before["vault"] + sign * amt
            and after["book"] == before["book"] + sign * amt,
            row,
        )
        check(
            after["owner"] == before["owner"] - (amt if pull else 0)
            and after["recipient"] == before["recipient"] + (0 if pull else amt),
            row,
        )
        check(
            after["allowance"] == before["allowance"] - (amt if pull else 0)
            and after["pool"] == before["pool"]
            and after["other"] == before["other"],
            row,
        )
        check(after["count"] == before["count"] + int(pull), row)
        check(
            after["exit" + str(before["count"] if pull else index_or_amount)]
            == (amt, not pull),
            row,
        )
    # An actual above-floor pull can back two smaller, individually constrained claims.
    node.tx(
        vault,
        data("pull(uint64,bool)", 199_999, False),
        True,
        "pull backing for partition",
    )
    node.tx(
        vault,
        data("split(uint256,uint64)", 2, 99_999),
        True,
        "partition credited claim",
    )
    before = node.state(vault, vcold)
    check(
        before["exit2"] == (100_000, False)
        and before["exit3"] == (99_999, False)
        and before["book"] == 199_999,
        before,
    )
    node.tx(
        vault,
        data("pay(uint256,bool)", 3, False),
        False,
        "pay below floor",
        "0x" + keccak(text="NativeDispatchFailed(bytes)")[:4].hex(),
    )
    after = node.state(vault, vcold)
    node.rows[-1].update(before=before, after=after)
    check(before == after, "sub-floor claim was consumed")
    node.tx(vault, data("pay(uint256,bool)", 2, False), True, "pay partition at floor")
    final = node.state(vault, vcold)
    node.rows[-1].update(before=after, after=final)
    check(
        final["book"] == final["vault"] == 99_999
        and final["exit3"] == (99_999, False)
        and final["exit2"] == (100_000, True),
        final,
    )
    return vault


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("wasm", type=Path)
    ap.add_argument("report", type=Path)
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--shifted", action="store_true")
    group.add_argument("--epoch", action="store_true")
    args = ap.parse_args()
    wasm = args.wasm.resolve()
    check(hashlib.sha256(wasm.read_bytes()).hexdigest() == SHA256, "wrong Wasm")
    check(not args.report.exists(), "use a new report path")
    check(shutil.disk_usage(ROOT).free > 11 * 1024**3, "requires more than 11 GiB free")
    node = Node("ranvier-native-" + secrets.token_hex(6))
    report = dict(
        image=IMAGE, release_sha256=SHA256, shifted=args.shifted, transactions=node.rows
    )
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
            seed(spec, args.shifted, args.epoch)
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
            epoch_report = None
            if args.epoch:
                epoch_report = report["epoch"] = []
            report["vault"] = cases(node, evm, args.shifted, epoch_report)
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
