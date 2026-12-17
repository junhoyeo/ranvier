# SPDX-License-Identifier: AGPL-3.0-or-later
"""Recover the journal of a mined Anvil execution. No signing or transaction submission."""

import hashlib
import json
import re

from authorization import registration
from engine import PROFILE
from policy import EXECUTION_SETTLED, anvil_client, check, execution_settlement_receipt, prepare, run
from proof_worker import atomic_json
from verify import KEYS, verify_settlement


def recover(path, job, args):
    """Called under the same tenant lock as proving, only for interrupted execution deliveries."""
    data = args.data
    check(args.execution and args.rpc and not args.prepare_only, "Not settling execution proofs")
    check(
        re.fullmatch("[0-9a-f]{64}", job["id"])
        and job["kind"] == "execution"
        and path == data / "execution-jobs" / (job["id"] + ".json")
        and not path.is_symlink()
        and (job["status"] == "recording" or job.get("settlement", {}).get("status") == "check-local-chain"),
        "Not an interrupted execution",
    )
    cfg = json.loads((data / "anvil-execution.json").read_text())
    event = job["event"]
    before, after = event["before"], event["after"]
    check(cfg["rpc"] == args.rpc and cfg["instance"] == before["instance"], "Another deployment")
    market = cfg["market"]
    check(re.fullmatch(r"0x[0-9a-f]{40}", market), "Invalid market")
    sender, _, _, _ = anvil_client(args.rpc)
    # Ask for one specific event first. An absent fill never triggers proving or resubmission.
    digest = "0x" + hashlib.sha256(bytes.fromhex(job["publicValues"].removeprefix("0x"))).hexdigest()
    check(digest == job["evidenceDigest"], "Wrong execution statement")
    query = {
        "address": market,
        "fromBlock": "0x0",
        "toBlock": "latest",
        "topics": [EXECUTION_SETTLED, digest, job["txHash"], job["postRoot"]],
    }
    logs = json.loads(run("cast", "rpc", "--rpc-url", args.rpc, "eth_getLogs", json.dumps(query)))
    check(len(logs) == 1 and not logs[0].get("removed"), "No unique canonical settlement")
    tx = logs[0]["transactionHash"]
    check(re.fullmatch(r"0x[0-9a-f]{64}", tx), "Invalid settlement transaction")
    mined = json.loads(run("cast", "rpc", "--rpc-url", args.rpc, "eth_getTransactionReceipt", tx))
    binding = execution_settlement_receipt(mined, market, digest, event)
    check(mined["logs"][0] == logs[0], "Settlement log and receipt disagree")
    values = prepare(data, job, args.binary, execution=True)
    key = KEYS["execution"]
    proof_dir = data / "execution" / job["id"]
    out = proof_dir / "verified"
    check(
        "0x" + values.hex() == job["publicValues"]
        and job["programKey"] == key
        and (proof_dir / "receipt.bin").read_bytes() == values
        and (out / "public-values.bin").read_bytes() == values
        and "0x" + (out / "solidity-proof.bin").read_bytes().hex() == job["proofBytes"],
        "Sealed execution bundle changed",
    )
    checked = run(args.runner, "--verify", args.elf, proof_dir / "receipt.bin", out / "proof.bin")
    check("vk=" + key in checked, "Wrong execution program")
    record = {
        "status": "settled-local",
        "chainId": 31337,
        "txHash": tx,
        "market": market,
        "verifier": cfg["verifier"],
        "operator": sender,
        "vaultId": "0x" + values[142:174].hex(),
        "balances": {k: after[k] for k in ("usdc", "btc", "used", "epoch", "actionNonce")},
        **binding,
    }
    if cfg.get("reserve"):
        record["reserve"] = cfg["reserve"]
        if cfg.get("mandateVersion") == 1:
            record["authorization"] = registration(data, market, before["epoch"])
    artifacts = json.loads((data / "evidence" / job["id"] / "proof-input.json").read_text())["artifacts"]
    receipt = dict(job, profile=PROFILE, artifacts=artifacts, settlement=record)
    verify_settlement(receipt, "execution", key, args.rpc, market)
    check(json.loads(path.read_text()) == job, "Execution changed during recovery")
    restored = dict(job, status="proven", settlement=record)
    restored.pop("error", None)
    atomic_json(path, restored)
    return tx
