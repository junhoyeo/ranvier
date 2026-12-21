#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prove queued CLMM swaps with SP1 policy or VM execution receipts; optionally settle on Anvil."""

import argparse
from contextlib import closing, contextmanager
import fcntl
import hashlib
import json
import os
import sqlite3
from pathlib import Path
import re
import struct
import subprocess
import time

from authorization import confirmed
from engine import NATIVE, PROFILE, ROOT, USDC, encoded, hexword
from proof_worker import atomic_json, proof_stage, sha256

ARTIFACTS = ROOT / "contracts/tao-proof/out"
EVIDENCE_FILES = ("signed-transaction.bcs", "parent.bcs", "batch.bcs", "output.bcs", "receipt.json")


def check(value, message):
    if not value:
        raise ValueError(message)


def replay(folder, event, binary):
    proc = subprocess.run(
        [binary, folder, folder],
        input='{"op":"replay"}',
        text=True,
        capture_output=True,
        check=True,
        timeout=120,
    )
    actual = json.loads(proc.stdout)
    check("error" not in actual, "Native replay failed")
    for key in ("txHash", "preRoot", "postRoot"):
        check(hexword(actual[key]) == event[key], "Replay head or signed transaction differs")
    for key in ("amount", "executedAt", "gasUsed"):
        check(actual[key] == event[key], "Replay trade fields differ: " + key)
    for side in ("before", "after"):
        check(actual["owner"] == event[side]["owner"], "Wrong owner")
        check(actual["agent"] == event[side]["agent"], "Wrong signer")
        for key, value in actual[side].items():
            check(value == event[side][key], "Replay state mismatch: " + key)
    return actual


def prepare(data, job, binary=NATIVE, *, execution=False):
    """Replay the sealed inputs before preparing either distinct SP1 statement."""
    tag = job["id"]
    check(re.fullmatch("[0-9a-f]{64}", tag), "Invalid job identity")
    folder = data / "evidence" / tag
    manifest = json.loads((folder / "proof-input.json").read_text())
    check(manifest["profile"]["kind"] == PROFILE and manifest["id"] == tag, "Expected the native lab profile")
    event = job["event"]
    check(event["ok"] and event["type"] == "swap", "Only successful trades have a policy receipt")
    for name in EVIDENCE_FILES:
        check(sha256(folder / name) == manifest["artifacts"][name], "Native evidence changed: " + name)
    receipt = json.loads((folder / "receipt.json").read_text())
    check(
        receipt["ok"] and receipt["id"] == tag and receipt["type"] == "execute_swap", "Unexpected VM receipt"
    )
    for field in ("preRoot", "postRoot", "txHash"):
        check(
            hexword(receipt[field]) == hexword(manifest[field]) == job[field] == event[field],
            "VM evidence mismatch: " + field,
        )
    check(sha256(folder / "signed-transaction.bcs") == job["txHash"][2:], "Wrong signed trade")
    check(receipt["executedAt"] == event["executedAt"], "Execution timestamp differs")
    actual = replay(folder, event, binary)
    a, b = event["before"], event["after"]
    check(a["enabled"] and b["enabled"] and b["head"] == event["postRoot"], "Inactive or stale vault")
    for field in ("instance", "agent", "owner", "epoch", "budget", "cap", "slippageBps", "expiresAt"):
        check(a[field] == b[field], "Trade changed the mandate")
    if execution:
        check(
            actual.get("executionCompatible") is True,
            "This snapshot uses unsupported delayed fields. Use a fresh lab for execution proofs.",
        )
        public = bytes.fromhex(actual["executionPublic"].removeprefix("0x"))
        check(len(public) == 282 and public[:5] == b"RVAE\x01", "Invalid execution statement")
        for start, value in (
            (14, event["preRoot"]),
            (46, event["postRoot"]),
            (78, event["txHash"]),
            (110, manifest["artifacts"]["output.bcs"]),
            (174, a["agent"]),
            (206, a["owner"]),
        ):
            expected = bytes.fromhex(value.removeprefix("0x"))
            check(public[start : start + len(expected)] == expected, "Wrong RVAE identity")
        check(
            struct.unpack(">7Q", public[226:])
            == (
                event["executedAt"],
                a["epoch"],
                a["actionNonce"],
                event["amount"],
                event["output"],
                (event["amount"] * (10000 - a["slippageBps"]) + 7999999) // 8000000,
                b["used"] * USDC,
            ),
            "RVAE differs from ledger",
        )
        return public
    return policy_statement(event, manifest["artifacts"])


def policy_statement(event, artifacts):
    a, b = event["before"], event["after"]
    evidence = {
        "profile": PROFILE,
        "artifacts": artifacts,
        "txHash": event["txHash"],
        "preRoot": event["preRoot"],
        "postRoot": event["postRoot"],
        "action": event,
    }
    commitment = hashlib.sha256(b"ranvier:autopilot:lab:v1\0" + encoded(evidence).encode()).digest()
    return commitment + struct.pack(
        ">15Q",
        a["usdc"],
        b["usdc"],
        a["btc"],
        b["btc"],
        a["used"],
        b["used"],
        a["budget"],
        a["cap"],
        a["slippageBps"],
        a["expiresAt"],
        event["executedAt"],
        a["actionNonce"],
        b["actionNonce"],
        event["amount"],
        event["output"],
    )


def run(*args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(result.stderr[-450:] or "Command failed: " + str(args[0]))
    return result.stdout.strip()


@contextmanager
def anvil_writer(data):
    """Provisioning and settlement share one Anvil operator nonce per stack."""
    root = data.parent.parent if data.parent.name == "vaults" else data
    with (root / "anvil-writer.lock").open("a") as lease:
        fcntl.flock(lease, fcntl.LOCK_EX)
        yield


def anvil_client(rpc):
    """Keep the deployment and all unlocked sends on the loopback development chain."""
    check(re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", rpc), "Local Anvil RPC required")
    check(run("cast", "chain-id", "--rpc-url", rpc) == "31337", "Expected Anvil chain 31337")
    check("anvil" in run("cast", "client", "--rpc-url", rpc).lower(), "Expected an Anvil dev node")
    sender = json.loads(run("cast", "rpc", "--rpc-url", rpc, "eth_accounts"))[0]
    check(re.fullmatch("0x[0-9a-fA-F]{40}", sender), "Expected a local Anvil account")

    def send(*arguments, account=sender):
        receipt = json.loads(
            run("cast", "send", "--unlocked", "--from", account, "--rpc-url", rpc, "--json", *arguments)
        )
        check(int(str(receipt["status"]), 0) == 1, "Reverted local transaction")
        return receipt

    def call(address, method, *arguments):
        return run("cast", "call", "--rpc-url", rpc, address, method, *arguments).split()[0].lower()

    def deploy(file, contract, constructor=""):
        artifact = json.loads((ARTIFACTS / (file + ".sol") / (contract + ".json")).read_text())
        return send("--create", artifact["bytecode"]["object"] + constructor)["contractAddress"]

    return sender, call, send, deploy


def anvil(rpc, out, key, values, proof, data, job):
    """Record and apply one verified statement to its pinned private deployment."""
    sender, call, send, deploy = anvil_client(rpc)
    event = job["event"]
    before, after = event["before"], event["after"]
    if job["kind"] == "execution":
        return settle_execution(rpc, out, key, values, proof, data, job, sender, call, send, deploy)
    vault_id = "0x" + hashlib.sha256(bytes.fromhex(before["instance"][2:] + before["owner"][2:])).hexdigest()
    config_path = data / "anvil.json"
    if config_path.exists():
        config = json.loads(config_path.read_text())
        verifier, registry, market = (config[k] for k in ("verifier", "registry", "market"))
        check(config["rpc"] == rpc and config["vaultId"] == vault_id, "Lab deployment changed")
    else:
        check(
            before["usdc"] == 20_000_000_000
            and before["btc"] == 6_000_000
            and before["used"] == 0
            and before["actionNonce"] == 0,
            "Earlier trades must settle first",
        )
        verifier = deploy("SP1VerifierGroth16", "SP1Verifier")
        args = run("cast", "abi-encode", "params(address,bytes32)", verifier, key)
        registry = deploy("AutopilotReceipts", "AutopilotReceipts", args[2:])
        args = run(
            "cast",
            "abi-encode",
            "params(address,bytes32,uint64,uint64)",
            registry,
            vault_id,
            str(before["usdc"]),
            str(before["btc"]),
        )
        market = deploy("AutopilotMarket", "AutopilotMarket", args[2:])
        atomic_json(
            config_path, dict(rpc=rpc, registry=registry, market=market, verifier=verifier, vaultId=vault_id)
        )
    check(
        call(market, "vaultId()(bytes32)") == vault_id
        and call(market, "registry()(address)") == registry.lower()
        and call(market, "operator()(address)") == sender.lower()
        and call(registry, "verifier()(address)") == verifier.lower()
        and call(registry, "programKey()(bytes32)") == key.lower(),
        "Wrong local proof deployment",
    )

    def counter(field):
        return int(call(market, field + "()(uint64)"), 0)

    for k in ("usdc", "btc"):
        check(counter(k) == before[k], "Local predecessor differs from native market")
    epoch = counter("epoch")
    check(epoch <= before["epoch"], "A newer mandate is already active")
    if epoch < before["epoch"]:
        check(before["actionNonce"] == 0 and not before["used"], "Missing prior orders in epoch")
        send(
            market,
            "openEpoch(uint64,uint64,uint64,uint64,uint64)",
            *(str(before[k]) for k in ("epoch", "budget", "cap", "slippageBps", "expiresAt")),
        )
    for k in ("epoch", "used", "actionNonce"):
        check(counter(k) == before[k], "Invalid pre-trade counters: " + k)
    verify_export(rpc, verifier, key, out)

    public = "0x" + values.hex()
    seal = send(registry, "record(bytes,bytes)", public, "0x" + proof.hex())
    digest = "0x" + values[:32].hex()
    check(
        call(registry, "commitments(bytes32)(bytes32)", digest) == "0x" + hashlib.sha256(values).hexdigest(),
        "Registry readback mismatch",
    )
    tx = send(market, "settle(bytes)", public)
    check(call(market, "settled(bytes32)(bool)", digest) == "true", "No settled marker")
    settled = {k: counter(k) for k in ("usdc", "btc", "used", "actionNonce", "epoch")}
    check(all(after[k] == v for k, v in settled.items()), "Local balances do not match VM")
    return {
        "status": "settled-local",
        "chainId": 31337,
        "txHash": tx["transactionHash"],
        "registryTxHash": seal["transactionHash"],
        "registry": registry,
        "market": market,
        "verifier": verifier,
        "balances": settled,
    }


def verify_export(rpc, verifier, key, out):
    validation_file = out / ("verification-" + str(time.time_ns()) + ".json")
    subprocess.run(
        [
            "python3",
            ROOT / "tools/recursive-integration/verify_groth16_evm.py",
            "--rpc",
            rpc,
            "--verifier",
            verifier,
            "--vkey",
            key,
            "--public-values",
            out / "public-values.bin",
            "--proof",
            out / "solidity-proof.bin",
            "--receipt",
            validation_file,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )


# cast keccak 'ExecutionSettled(bytes32,bytes32,bytes32,uint64,uint64)'
EXECUTION_SETTLED = "0x538f8c2ede0678d35af8901ecfae708d66ce6bbafdf29afb40ed16f6fc155ab3"


def execution_settlement_receipt(receipt, market, digest, event):
    """Bind the one ExecutionSettled event to the signed Move swap and its mined transaction."""
    block_hash = receipt.get("blockHash", "")
    tx_hash = receipt.get("transactionHash", "")
    check(
        re.fullmatch(r"0x[0-9a-fA-F]{64}", block_hash)
        and re.fullmatch(r"0x[0-9a-fA-F]{64}", tx_hash)
        and int(str(receipt["blockNumber"]), 0) > 0
        and int(str(receipt["status"]), 0) == 1
        and receipt["to"].lower() == market.lower(),
        "Missing successful execution settlement receipt",
    )
    topics = [
        EXECUTION_SETTLED,
        digest.lower(),
        event["txHash"].lower(),
        event["postRoot"].lower(),
    ]
    logs = receipt.get("logs", [])
    check(len(logs) == 1, "Missing or ambiguous ExecutionSettled event")
    log = logs[0]
    check(
        log["address"].lower() == market.lower()
        and [topic.lower() for topic in log["topics"]] == topics
        and log["data"].lower() == f"0x{event['amount']:064x}{event['output']:064x}"
        and log["transactionHash"].lower() == tx_hash.lower()
        and log["blockHash"].lower() == block_hash.lower()
        and int(str(log["blockNumber"]), 0) == int(str(receipt["blockNumber"]), 0)
        and not log.get("removed")
        and int(str(log["logIndex"]), 0) >= 0,
        "ExecutionSettled event does not match this transaction",
    )
    return {
        "block": int(str(receipt["blockNumber"]), 0),
        "blockHash": block_hash.lower(),
        "executionEvent": {"logIndex": int(str(log["logIndex"]), 0), "receiptDigest": digest.lower()},
    }


def settle_execution(rpc, out, key, values, proof, data, job, sender, call, send, deploy):
    """Accept RVAE only on the independent test ledger. Never routes to a TAO escrow."""
    before, after = (job["event"][side] for side in ("before", "after"))
    config_path = data / "anvil-execution.json"
    vault_id = "0x" + values[142:174].hex()
    permission = None
    reserve = None
    if config_path.exists():
        config = json.loads(config_path.read_text())
        check(config["rpc"] == rpc and config["instance"] == before["instance"], "Execution profile changed")
        verifier, market = config["verifier"], config["market"]
        reserve = config.get("reserve")
        if reserve:
            check(call(market, "reserve()(address)") == reserve, "Execution reserve changed")
            if config.get("mandateVersion") == 1:
                permission = confirmed(data, market, before, call)
    else:
        check(
            before["usdc"] == 20_000 * USDC
            and before["btc"] == 6_000_000
            and not before["actionNonce"]
            and not before["used"],
            "Missing earlier execution",
        )
        verifier = deploy("SP1VerifierGroth16", "SP1Verifier")
        args = run(
            "cast",
            "abi-encode",
            "params(address,bytes32,bytes32,bytes32,address,uint8,bytes32,uint64,uint64,uint64,uint64)",
            verifier,
            key,
            vault_id,
            before["agent"],
            before["owner"],
            str(values[5]),
            job["preRoot"],
            str(before["usdc"]),
            str(before["btc"]),
            "0",
            "0",
        )
        market = deploy("AutopilotExecution", "AutopilotExecution", args[2:])
        atomic_json(config_path, dict(rpc=rpc, verifier=verifier, market=market, instance=before["instance"]))

    for field, expected in (
        ("verifier()(address)", verifier),
        ("operator()(address)", sender),
        ("programKey()(bytes32)", key),
        ("vaultId()(bytes32)", vault_id),
        ("owner()(address)", before["owner"]),
        ("agent()(bytes32)", before["agent"]),
    ):
        check(call(market, field) == expected.lower(), "Wrong execution deployment: " + field)
    check(int(call(market, "moveChainId()(uint8)"), 0) == values[5], "Wrong Move chain")

    def balances():
        result = {
            field: int(call(market, field + "()(uint64)"), 0)
            for field in ("usdc", "btc", "spent", "actionNonce", "epoch")
        }
        check(result["spent"] % USDC == 0, "Fractional spend")
        result["used"] = result.pop("spent") // USDC
        return result

    previous = balances()
    check(all(previous[k] == before[k] for k in ("usdc", "btc")), "Wrong preceding balances")
    if previous["epoch"] != before["epoch"]:
        check(
            previous["epoch"] < before["epoch"] and not before["actionNonce"] and not before["used"],
            "Unexpected epoch transition",
        )
    else:
        check(
            previous["used"] == before["used"] and previous["actionNonce"] == before["actionNonce"],
            "Wrong preceding action",
        )
    verify_export(rpc, verifier, key, out)
    zero = "0x" + "00" * 32
    if call(market, "pendingPreRoot()(bytes32)") == zero:
        send(market, "pinPreRoot(bytes32)", job["preRoot"])
    check(call(market, "pendingPreRoot()(bytes32)") == job["preRoot"], "Unexpected pending Move root")
    tx = send(market, "settle(bytes,bytes)", "0x" + values.hex(), "0x" + proof.hex())
    digest = "0x" + hashlib.sha256(values).hexdigest()
    receipt = execution_settlement_receipt(tx, market, digest, job["event"])
    check(
        call(market, "settled(bytes32)(bool)", digest) == "true"
        and call(market, "settledTransactions(bytes32)(bool)", job["txHash"]) == "true"
        and call(market, "lastPostRoot()(bytes32)") == job["postRoot"]
        and call(market, "pendingPreRoot()(bytes32)") == zero,
        "Missing execution settlement",
    )
    settled = balances()
    check(all(after[k] == v for k, v in settled.items()), "Post-state differs from Move")
    return dict(
        status="settled-local",
        chainId=31337,
        txHash=tx["transactionHash"],
        market=market,
        verifier=verifier,
        operator=sender,
        vaultId=vault_id,
        balances=settled,
        **receipt,
        **({"reserve": reserve} if reserve else {}),
        **({"authorization": permission} if permission else {}),
    )


def needs_recovery(job, args):
    return (
        args.execution
        and args.rpc
        and not args.prepare_only
        and (
            job["status"] == "recording"
            or (job["status"] == "proven" and job.get("settlement", {}).get("status") == "check-local-chain")
        )
    )


def process(path, args):
    """Serialize resource-heavy jobs across stacks that share a prover machine."""
    if args.execution and args.rpc and not args.prepare_only:
        job = json.loads(path.read_text())
        if needs_recovery(job, args):
            # The caller holds the per-vault lock. This path never starts a proof or sends a transaction.
            from recover_execution import recover

            return recover(path, job, args)
    slot = os.environ.get("RANVIER_PROVER_LOCK")
    if not slot or args.prepare_only:
        return process_job(path, args)
    lock = Path(slot)
    check(lock.is_absolute(), "Use an absolute local prover lock path")
    with lock.open("a") as lease:
        # Leave the receipt queued, with no proving clock, until we own the slot.
        fcntl.flock(lease, fcntl.LOCK_EX)
        return process_job(path, args)


def process_job(path, args):
    job = json.loads(path.read_text())
    kind = "execution" if args.execution else "policy"
    check(job["kind"] == kind, "Wrong proof job type")
    if job["status"] not in ("queued", "proving", "proven") or "settlement" in job:
        return
    data = args.data
    directory = data / kind / path.stem
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    frame, out = directory / "receipt.bin", directory / "verified"
    try:
        check(path.stem == job["id"], "Mismatched job id")
        values = prepare(data, job, args.binary, execution=args.execution)
        if frame.exists():
            check(frame.read_bytes() == values, "Evidence changed after enqueue")
        else:
            frame.write_bytes(values)
        if args.prepare_only:
            print(frame)
            return
        digest = hashlib.sha256(values).digest() if args.execution else values[:32]
        job.update(status="proving", evidenceDigest="0x" + digest.hex())
        atomic_json(path, job)
        if not out.exists():
            # A killed prover cannot leave a partially written 'verified' bundle.
            pending = directory / ("pending-" + str(time.time_ns()))
            inputs = []
            if args.execution:
                folder = data / "evidence" / job["id"]
                inputs = [folder / name for name in ("parent.bcs", "batch.bcs", "signed-transaction.bcs")]
            proof_stage(
                data,
                job["id"],
                kind,
                [args.runner, args.elf, frame, *inputs],
                [str(args.runner), "--prove", str(args.elf), str(frame), str(pending), *map(str, inputs)],
            )
            pending.rename(out)
        check((out / "public-values.bin").read_bytes() == values, "Public values do not match the trade")
        check(
            prepare(data, job, args.binary, execution=args.execution) == values,
            "Native evidence changed while proving",
        )
        verified = run(args.runner, "--verify", args.elf, frame, out / "proof.bin")
        key = (out / "solidity-vk.txt").read_text().strip()
        check(re.fullmatch(r"0x[a-fA-F0-9]{64}", key) and "vk=" + key in verified, "Program key mismatch")
        proof = (out / "solidity-proof.bin").read_bytes()
        check(len(proof) == 356, "Unexpected Groth16 proof size")
        job.update(
            status="proven", publicValues="0x" + values.hex(), programKey=key, proofBytes="0x" + proof.hex()
        )
        if args.rpc:
            job["status"] = "recording"
            atomic_json(path, job)
            with anvil_writer(data):
                job["settlement"] = anvil(args.rpc, out, key, values, proof, data, job)
            job["status"] = "proven"
        atomic_json(path, job)
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError, struct.error) as exc:
        print(f"{path.name}: {exc}", flush=True)
        if job["status"] == "recording":
            job.update(
                status="proven",
                settlement={"status": "check-local-chain"},
                error="Local submission interrupted. Inspect Anvil before retrying.",
            )
        else:
            job.update(status="failed", error=f"{kind.capitalize()} proof failed. See the local worker log.")
        atomic_json(path, job)
        raise


def ordered_jobs(data, *, execution=False, create=True):
    """SQLite order survives retries, job-file rewrites and clock changes."""
    with closing(sqlite3.connect((data / "autopilot.sqlite").as_uri() + "?mode=ro", uri=True)) as conn:
        rows = conn.execute(
            "SELECT job_id,proof_job FROM events WHERE proof_job IS NOT NULL ORDER BY id"
        ).fetchall()
    for tag, original in rows:
        path = data / "jobs" / (tag + ".json")
        if not path.exists():
            break  # outbox delivery pending; later fills depend on this one
        source = json.loads(original)
        if execution:
            # Never overwrite a separate policy receipt or pass this lab job to the v3 importer.
            path = data / "execution-jobs" / (tag + ".json")
            source["kind"] = "execution"
            if not path.exists():
                if not create:
                    break
                atomic_json(path, source)
        item = json.loads(path.read_text())
        for name in ("id", "kind", "event", "txHash", "preRoot", "postRoot"):
            check(item[name] == source[name], "Changed queued transaction: " + tag)
        yield path, item


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--binary", type=Path, default=NATIVE)
    parser.add_argument("--runner", type=Path)
    parser.add_argument("--elf", type=Path)
    parser.add_argument(
        "--execution",
        action="store_true",
        help="Prove signed Move VM execution (RVAE) instead of policy arithmetic",
    )
    parser.add_argument("--rpc", help="Optional local Anvil URL http://127.0.0.1:PORT, chain 31337")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--prepare-only", action="store_true")
    args = parser.parse_args()
    args.data = args.data.resolve(strict=True)
    name = "autopilot-execution" if args.execution else "autopilot-policy"
    args.runner = args.runner or ROOT / "target" / name / name
    args.elf = args.elf or ROOT / "target" / name / ("ranvier-" + name)
    if not args.prepare_only and not (
        args.elf and args.runner and args.elf.is_file() and args.runner.is_file()
    ):
        parser.error("Pass the locally built --runner and --elf")
    os.umask(0o077)
    with (args.data / "policy-worker.lock").open("a") as lease:
        fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        while True:
            for path, row in ordered_jobs(args.data, execution=args.execution):
                if row.get("status") == "proven" and (
                    not args.rpc or row.get("settlement", {}).get("status") == "settled-local"
                ):
                    continue
                if needs_recovery(row, args):
                    try:
                        tx_hash = process(path, args)
                    except (
                        OSError,
                        KeyError,
                        TypeError,
                        ValueError,
                        RuntimeError,
                        subprocess.SubprocessError,
                    ) as error:
                        raise SystemExit(f"Reconcile {path.name} before advancing: {error}") from error
                    print("Recovered existing execution settlement:", tx_hash, flush=True)
                    continue
                if (
                    row["status"] in ("failed", "recording")
                    or row.get("settlement", {}).get("status") == "check-local-chain"
                ):
                    raise SystemExit(f"Reconcile interrupted earlier job {path.name} before advancing.")
                process(path, args)
            if args.once or args.prepare_only:
                return
            time.sleep(2)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
