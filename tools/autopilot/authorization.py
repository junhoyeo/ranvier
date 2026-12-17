# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reconstruct a committed Move mandate and check it against the original EIP-712 signer."""

from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3
import subprocess

from engine import NATIVE, ROOT, hexword, mandate, require
from proof_worker import atomic_json

TERMS = ("budget", "cap", "slippageBps", "expiresAt")
CHECKER = ROOT / "examples/typed-actions/verify-mandate.mjs"


def native_replay(folder, op, binary=NATIVE):
    result = subprocess.run(
        [binary, folder, folder], input=json.dumps({"op": op}), text=True, capture_output=True, timeout=120
    )
    require(result.returncode == 0, "Native replay failed")
    replayed = json.loads(result.stdout)
    require("error" not in replayed, "Rejected sealed Move evidence")
    return replayed


def check_wallet(request):
    result = subprocess.run(
        ["node", CHECKER], input=json.dumps(request), text=True, capture_output=True, timeout=75
    )
    require(result.returncode == 0, "Could not verify or relay the signed mandate")
    result = json.loads(result.stdout)
    require(result["recovered"] == request["typedData"]["message"]["owner"], "Wrong authorization signer")
    require(re.fullmatch("0x[0-9a-f]{64}", result["digest"]), "Invalid EIP-712 digest")
    return result


def replay_permission(data: Path, tag, event, binary=NATIVE):
    require(re.fullmatch(r"[a-f0-9]{64}", tag), "Invalid control transaction ID")
    raw = native_replay(data / "evidence" / tag, "replay-mandate", binary)
    before, after = event["before"], event["after"]
    require(
        event["ok"]
        and raw["action"].lower() == event["type"]
        and all(hexword(raw[k]) == event[k] for k in ("txHash", "preRoot", "postRoot"))
        and raw["agent"] == before["agent"] == after["agent"]
        and raw["owner"] == after["owner"]
        and before["instance"] == after["instance"]
        and raw["executedAt"] == event["executedAt"]
        and raw["nonce"] == before["nonce"]
        and raw["epoch"] == raw["nonce"] + 1 == after["epoch"] == after["nonce"],
        "Move authorization and ledger disagree",
    )
    if raw["action"] == "Grant":
        require(all(raw[k] == after[k] for k in TERMS) and after["enabled"], "Grant terms differ")
    else:
        require(not after["enabled"], "Revoked mandate remains active")
    typed = mandate(before, raw["owner"], raw["action"], *(raw[k] for k in TERMS), at=raw["executedAt"])
    request = {"typedData": typed, "signature": raw.pop("signature")}
    return raw, request


def committed_grant(data, state, binary):
    # Select the permission for this exact trade, even if a newer permission is now active.
    with closing(sqlite3.connect((data / "autopilot.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        rows = db.execute(
            """SELECT job_id,payload FROM events WHERE json_extract(payload,'$.type')='grant'
               AND json_extract(payload,'$.after.epoch')=?""",
            (state["epoch"],),
        ).fetchmany(2)
    require(len(rows) == 1, "Missing or ambiguous wallet grant")
    tag, payload = rows[0]
    event = json.loads(payload)
    raw, request = replay_permission(data, tag, event, binary)
    require(raw["nonce"] != 0 or len(raw["funding"]) == 2, "Missing initial test funding evidence")
    require(raw["head"] == event["after"]["head"], "Mismatched committed grant head")
    require(
        all(event["after"][k] == state[k] for k in (*TERMS, "agent", "owner", "instance", "epoch", "nonce"))
        and raw["vault"] == state["vault"],
        "Grant does not bind this vault",
    )
    return raw, request


def register(data, state, config, operator, call, binary=NATIVE):
    """Only during provisioning, under anvil_writer. No replay after an ambiguous send."""
    market = config["market"]
    require(call(market, "instance()(bytes32)") == state["instance"], "Wrong mandate domain")
    epoch = state["epoch"]
    path = data / "authorizations" / f"{epoch}.json"
    require(not path.is_symlink(), "Refusing a linked mandate journal")
    raw, request = committed_grant(data, state, binary)
    checked = check_wallet(request)
    digest = checked["digest"]
    terms = [str(raw[k]) for k in (*TERMS, "nonce")]
    require(
        call(market, "digestFor(uint64,uint64,uint64,uint64,uint64)(bytes32)", *terms) == digest,
        "Settlement and wallet EIP-712 digests differ",
    )
    expected = {"epoch": epoch, "market": market, "digest": digest, "moveTxHash": raw["txHash"]}
    observed = int(call(market, "authorizedEpoch()(uint64)"), 0)
    lookup_only = observed == epoch
    if path.exists():
        prior = json.loads(path.read_text())
        require(
            prior.get("status") in ("authorized-local", "submitting")
            and all(prior[k] == v for k, v in expected.items()),
            "Inspect the previous mandate delivery before retrying",
        )
        require(
            lookup_only and call(market, "mandateDigest()(bytes32)") == digest,
            "Existing mandate delivery differs from ledger",
        )
        if prior["status"] == "authorized-local":
            return
    else:
        require(observed <= epoch, "Unexpected existing authorization")
        if not lookup_only:
            atomic_json(path, {**expected, "status": "submitting"})
    deployment = {"rpc": config["rpc"], "market": market, "operator": operator, "lookupOnly": lookup_only}
    result = check_wallet({**request, "deployment": deployment})
    require(
        result["digest"] == digest
        and call(market, "mandateDigest()(bytes32)") == digest
        and int(call(market, "authorizedEpoch()(uint64)"), 0) == epoch,
        "Missing on-chain mandate",
    )
    atomic_json(path, {**expected, "txHash": result["txHash"], "status": "authorized-local"})


def registration(data, market, epoch):
    """Public references only. The caller must verify them at the appropriate ledger block."""
    journal = data / "authorizations" / f"{epoch}.json"
    require(journal.is_file() and not journal.is_symlink(), "Missing authorization journal")
    item = json.loads(journal.read_text())
    require(
        item.get("status") == "authorized-local"
        and item.get("epoch") == epoch
        and item.get("market") == market
        and all(re.fullmatch("0x[0-9a-f]{64}", str(item.get(k))) for k in ("digest", "moveTxHash", "txHash")),
        "Reconcile the mandate with its execution ledger",
    )
    return {key: item[key] for key in ("digest", "txHash", "moveTxHash", "epoch")}


def confirmed(data, market, state, call):
    """Check the live registration before a new settlement or deposit."""
    epoch = state["epoch"]
    item = registration(data, market, epoch)
    fields = (*[str(state[k]) for k in TERMS], str(epoch - 1))
    require(
        call(market, "instance()(bytes32)") == state["instance"]
        and int(call(market, "authorizedEpoch()(uint64)"), 0) == epoch
        and call(market, "mandateDigest()(bytes32)") == item["digest"]
        and call(market, "digestFor(uint64,uint64,uint64,uint64,uint64)(bytes32)", *fields) == item["digest"],
        "Settlement authorization is for a different mandate",
    )
    return item
