#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Seal each successful CLMM trade into an SP1 policy receipt, optionally register it on local Anvil."""

import argparse
from contextlib import closing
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

from engine import NATIVE, PROFILE, ROOT, encoded, hexword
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


def prepare(data, job, binary=NATIVE):
    """The statement proves policy arithmetic; it is not a VM or authorization proof."""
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
    replay(folder, event, binary)
    a, b = event["before"], event["after"]
    check(a["enabled"] and b["enabled"] and b["head"] == event["postRoot"], "Inactive or stale vault")
    for field in ("instance", "agent", "owner", "epoch", "budget", "cap", "slippageBps", "expiresAt"):
        check(a[field] == b[field], "Trade changed the mandate")
    evidence = {
        "profile": PROFILE,
        "artifacts": manifest["artifacts"],
        "txHash": job["txHash"],
        "preRoot": job["preRoot"],
        "postRoot": job["postRoot"],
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


def anvil(rpc, out, key, values, proof, data, job):
    """Record and apply a policy statement on the same private lab deployment."""
    check(re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", rpc), "Local Anvil RPC required")
    check(run("cast", "chain-id", "--rpc-url", rpc) == "31337", "Expected Anvil chain 31337")
    check("anvil" in run("cast", "client", "--rpc-url", rpc).lower(), "Expected an Anvil dev node")
    sender = json.loads(run("cast", "rpc", "--rpc-url", rpc, "eth_accounts"))[0]
    check(re.fullmatch("0x[0-9a-fA-F]{40}", sender), "Expected a local Anvil account")

    def send(*arguments):
        receipt = json.loads(
            run("cast", "send", "--unlocked", "--from", sender, "--rpc-url", rpc, "--json", *arguments)
        )
        check(int(str(receipt["status"]), 0) == 1, "Reverted local transaction")
        return receipt

    def call(address, method, *arguments):
        return run("cast", "call", "--rpc-url", rpc, address, method, *arguments).split()[0].lower()

    def deploy(file, contract, constructor=""):
        artifact = json.loads((ARTIFACTS / (file + ".sol") / (contract + ".json")).read_text())
        return send("--create", artifact["bytecode"]["object"] + constructor)["contractAddress"]

    event = job["event"]
    before, after = event["before"], event["after"]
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


def process(path, args):
    job = json.loads(path.read_text())
    if job.get("kind") != "policy":
        return
    if job["status"] not in ("queued", "proving", "proven") or "settlement" in job:
        return
    data = args.data
    directory = data / "policy" / path.stem
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    frame, out = directory / "receipt.bin", directory / "verified"
    try:
        check(path.stem == job["id"], "Mismatched job id")
        values = prepare(data, job, args.binary)
        if frame.exists():
            check(frame.read_bytes() == values, "Evidence changed after enqueue")
        else:
            frame.write_bytes(values)
        if args.prepare_only:
            print(frame)
            return
        job.update(status="proving", evidenceDigest="0x" + values[:32].hex())
        atomic_json(path, job)
        if not out.exists():
            # A killed prover cannot leave a partially written 'verified' bundle.
            pending = directory / ("pending-" + str(time.time_ns()))
            proof_stage(
                data,
                job["id"],
                "policy",
                [args.runner, args.elf, frame],
                [str(args.runner), "--prove", str(args.elf), str(frame), str(pending)],
            )
            pending.rename(out)
        check((out / "public-values.bin").read_bytes() == values, "Public values do not match the trade")
        check(prepare(data, job, args.binary) == values, "Native evidence changed while proving")
        verified = run(args.runner, "--verify", args.elf, frame, out / "proof.bin")
        key = (out / "solidity-vk.txt").read_text().strip()
        check(re.fullmatch(r"0x[a-fA-F0-9]{64}", key) and "vk=" + key in verified, "Program key mismatch")
        proof = (out / "solidity-proof.bin").read_bytes()
        check(len(proof) == 356, "Unexpected Groth16 proof size")
        job.update(
            status="proven", publicValues="0x" + values.hex(), programKey=key, proofBytes="0x" + proof.hex()
        )
        atomic_json(path, job)
        if args.rpc:
            job["status"] = "recording"
            atomic_json(path, job)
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
            job.update(status="failed", error="Policy proof failed. See the local worker log.")
        atomic_json(path, job)
        raise


def ordered_jobs(data):
    """SQLite order survives retries, job-file rewrites and clock changes."""
    with closing(sqlite3.connect((data / "autopilot.sqlite").as_uri() + "?mode=ro", uri=True)) as conn:
        rows = conn.execute(
            "SELECT job_id,proof_job FROM events WHERE proof_job IS NOT NULL ORDER BY id"
        ).fetchall()
    for tag, original in rows:
        path = data / "jobs" / (tag + ".json")
        if not path.exists():
            break  # outbox delivery pending; later fills depend on this one
        item = json.loads(path.read_text())
        source = json.loads(original)
        for name in ("id", "kind", "event", "txHash", "preRoot", "postRoot"):
            check(item[name] == source[name], "Changed queued transaction: " + tag)
        yield path, item


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--binary", type=Path, default=NATIVE)
    parser.add_argument("--runner", type=Path, default=ROOT / "target/autopilot-policy/autopilot-policy")
    parser.add_argument("--elf", type=Path, default=ROOT / "target/autopilot-policy/ranvier-autopilot-policy")
    parser.add_argument("--rpc", help="Optional local Anvil URL http://127.0.0.1:PORT, chain 31337")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--prepare-only", action="store_true")
    args = parser.parse_args()
    args.data = args.data.resolve(strict=True)
    if not args.prepare_only and not (
        args.elf and args.runner and args.elf.is_file() and args.runner.is_file()
    ):
        parser.error("Pass the locally built --runner and --elf")
    os.umask(0o077)
    with (args.data / "policy-worker.lock").open("a") as lease:
        fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        while True:
            for path, row in ordered_jobs(args.data):
                if row.get("status") == "proven" and (
                    not args.rpc or row.get("settlement", {}).get("status") == "settled-local"
                ):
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
    main()
