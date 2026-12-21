#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only replay of a private vault journal from its first EIP-712 grant."""

import argparse
from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3

from authorization import check_wallet, native_replay, replay_permission
from engine import ARTIFACTS, NATIVE, hexword, outcome, require
from policy import replay
from proof_worker import sha256


def audit(data, binary=NATIVE, *, packages=ARTIFACTS, allow_missing_seed=False):
    """Check each signed transition, including kept aborts. Never load the signing keys."""
    with closing(sqlite3.connect((data / "autopilot.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        rows = db.execute("SELECT job_id,payload FROM events ORDER BY id").fetchall()
        head = json.loads(db.execute("SELECT state FROM vault WHERE singleton=1").fetchone()[0])
    require(rows, "A recorded wallet grant is required")
    previous = resource = snapshot = version = None
    executed_at = 0
    records = []
    complete = True
    for index, (tag, payload) in enumerate(rows):
        require(re.fullmatch("[0-9a-f]{64}", tag), "Wrong action identifier")
        event = json.loads(payload)
        before, after = event["before"], event["after"]
        folder = data / "evidence" / tag
        require(
            before == previous if index else event["type"] == "grant" and before["nonce"] == 0,
            "Discontinuous vault journal",
        )
        require(event["executedAt"] >= executed_at, "Nonmonotonic clock")
        executed_at = event["executedAt"]
        result = {"type": event["type"], "txHash": event["txHash"], "code": event["code"]}
        control = event["type"] in ("grant", "revoke")
        if control:
            actual, request = replay_permission(data, tag, event, binary)
            require(
                all(sha256(packages / name) == digest for name, digest in actual["modules"].items()),
                "Deployed Move module differs from the package build",
            )
            result["walletDigest"] = check_wallet(request)["digest"]
            require(event["code"] == "OK", "Wrong permission status")
            if not index and not actual["funding"]:
                require(allow_missing_seed, "Legacy grant lacks both signed test deposits")
                complete = False
            else:
                require(actual["head"] == after["head"], "Control action produced the wrong head")
                require(
                    all(after[k] == v for k, v in actual["policy"].items()), "Wrong grant or revoke state"
                )
            if actual["funding"]:
                require(index == 0 and len(actual["funding"]) == 2, "Unexpected faucet activity")
                result["testFunding"] = actual["funding"]
        elif event["ok"]:
            actual = replay(folder, event, binary)
            require(
                event["type"] == "swap"
                and event["code"] == "OK"
                and before["enabled"]
                and after["btc"] - before["btc"] == event["output"]
                and before["usdc"] - after["usdc"] == event["amount"],
                "Wrong fill",
            )
            result["amount"] = event["amount"]
            result["output"] = event["output"]
        else:
            actual = native_replay(folder, "replay-abort", binary)
            require(
                outcome({**actual, "ok": False}) == event["code"]
                and actual["code"] == event["vmStatus"]
                and actual["amount"] == event["amount"]
                and event["output"] == 0
                and event["gasUsed"] == actual["gasUsed"]
                and all(before[k] == v == after[k] for k, v in actual["policy"].items()),
                "Wrong rejected action or mutated vault",
            )
            result["amount"] = actual["amount"]
        require(
            actual["executedAt"] == event["executedAt"]
            and actual["gasUsed"] == event["gasUsed"]
            and all(hexword(actual[k]) == event[k] for k in ("preRoot", "postRoot", "txHash"))
            and actual["owner"] == after["owner"]
            and actual["agent"] == after["agent"]
            and before["instance"] == after["instance"]
            and before["agent"] == after["agent"]
            and (after.get("vault") is None or actual["vault"] == after["vault"]),
            "Wrong identity, transaction or root",
        )
        if not control:
            require(after["head"] == event["postRoot"], "Wrong committed head")
        if index:
            prior = actual["beforeVaultResourceSha256"] if event["ok"] else actual["vaultResourceSha256"]
            require(prior == resource, "Grant resource changed outside a recorded transition")
            require(version == actual["parentVersion"], "Missing or reordered transaction")
            if snapshot is not None:
                require(snapshot == actual["previousSnapshot"], "Unexplained change in Move state")
        version = actual["parentVersion"] + (3 if index == 0 else 1)
        snapshot = actual["nextSnapshot"] if complete or index else None
        resource = actual.get("afterVaultResourceSha256") or actual["vaultResourceSha256"]
        previous = after
        records.append(result)
    require(previous == head, "Replayed vault differs from committed head")
    return {
        "owner": head["owner"],
        "vault": actual["vault"],
        "head": head["head"],
        "testFundingReplayed": complete,
        "records": records,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path, help="Single-vault directory containing autopilot.sqlite")
    parser.add_argument("--binary", type=Path, default=NATIVE)
    parser.add_argument("--packages", type=Path, default=ARTIFACTS)
    parser.add_argument(
        "--allow-missing-seed",
        action="store_true",
        help="Permit a legacy gap for the two initial lab mints, reported in the result",
    )
    args = parser.parse_args()
    print(
        json.dumps(
            audit(
                args.data.resolve(),
                args.binary,
                packages=args.packages,
                allow_missing_seed=args.allow_missing_seed,
            ),
            indent=2,
        )
    )
