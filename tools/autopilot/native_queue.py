# SPDX-License-Identifier: AGPL-3.0-or-later
"""Ordered delivery of completed proofs to the isolated development chain."""

from contextlib import closing, contextmanager
import fcntl
import hashlib
import json
import logging
from pathlib import Path
import sqlite3
import subprocess

from engine import PROFILE
from fleet_worker import discover, reject_link
from policy import check, ordered_jobs, prepare
from proof_worker import atomic_json


@contextmanager
def publisher_lock(directory: Path):
    """All Autopilot publishers on this chain share one dev account and nonce."""
    with (directory / "autopilot-publisher.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def identity(data, owner):
    with closing(sqlite3.connect((data / "autopilot.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        state = json.loads(db.execute("SELECT state FROM vault WHERE singleton=1").fetchone()[0])
    check(state["owner"] == "0x" + owner, "Wrong wallet directory")
    return {key: state[key] for key in ("owner", "agent", "instance")}


def publish_jobs(directory, deployment, data, execution, *, settle_market=False, owner=None):
    """Preserve SQLite order. Fleet passes deliver at most one new trade per owner."""
    from native_receipts import record
    from native_market import settle

    kind = "execution" if execution else "policy"
    registry = json.loads((deployment / "board.json").read_text())["contractAddress"]
    wallet = identity(data, owner) if owner is not None else None
    for path, job in ordered_jobs(data, execution=execution, create=False):
        if job["status"] != "proven":
            return
        if job.get("settlement", {}).get("status") == "check-local-chain":
            raise ValueError("Reconcile the local transaction before private delivery")
        tag = job["id"]
        check(
            tag == path.stem and len(tag) == 64 and all(c in "0123456789abcdef" for c in tag),
            "Invalid job identity",
        )
        if wallet:
            check(
                all(
                    job["event"][side][key] == value
                    for side in ("before", "after")
                    for key, value in wallet.items()
                ),
                "Trade belongs to a different wallet or agent",
            )
        out = data / "native-records" / kind / (tag + ".json")
        included = out.with_suffix(".included.json")
        settled = data / "native-market" / kind / (tag + ".settled.json")
        delivery = out.with_suffix(".delivery.json")
        for file in (path, included, settled, delivery):
            reject_link(file, "private delivery file")
        digest = hashlib.sha256(bytes.fromhex(job["publicValues"].removeprefix("0x"))).hexdigest()

        def matching(result, status):
            check(
                result["kind"] == kind
                and result["status"] == status
                and result["transaction"] == job["txHash"]
                and result["registry"] == registry
                and result["statementSha256"] == digest,
                "Private delivery differs from this job or registry",
            )

        if included.exists():
            existing = json.loads(included.read_text())
            matching(existing, "included-private")
            if not settle_market or settled.exists():
                if settle_market:
                    matching(json.loads(settled.read_text()), "settled-private")
                continue
        else:
            check(not settled.exists(), "Market entry without a registry record")

        stage = "settlement" if included.exists() else "registration"

        def mark(status):
            atomic_json(
                delivery,
                {
                    "kind": kind,
                    "transaction": job["txHash"],
                    "statementSha256": digest,
                    "stage": stage,
                    "status": status,
                },
            )

        # A failed submission needs reconciliation before retries. An
        # interrupted attempt with no journal can be replayed from its inputs.
        if delivery.exists() and json.loads(delivery.read_text())["status"] == "needs-review":
            raise ValueError("Reconcile private delivery before retrying")
        try:
            mark("pending-private")
            manifest = json.loads((data / "evidence" / tag / "proof-input.json").read_text())
            check(manifest["id"] == tag and manifest["profile"]["kind"] == PROFILE, "Wrong evidence")
            archive = {**job, "profile": PROFILE, "artifacts": manifest["artifacts"]}
            if wallet:
                check(
                    prepare(data, job, execution=execution).hex() == job["publicValues"][2:],
                    "Proof differs from native replay",
                )
            with publisher_lock(directory):
                if not included.exists():
                    check(
                        not out.exists() and not out.with_suffix(".submitted.json").exists(),
                        "Private submission already journaled; reconcile before continuing",
                    )
                    record(directory, deployment, archive, kind, out)
                    existing = json.loads(included.read_text())
                    matching(existing, "included-private")
                if settle_market:
                    stage = "settlement"
                    mark("pending-private")
                    settle(directory, deployment, data, archive, existing)
                    matching(json.loads(settled.read_text()), "settled-private")
            delivery.unlink()
        except Exception:
            mark("needs-review")
            raise
        if wallet:
            return


def publish_fleet(directory, deployment, data, execution, *, settle_market=False):
    """Keep another wallet serviceable when one wallet needs reconciliation."""
    from native_settlement import native_chain

    failed = 0
    for owner, ledger in discover(data):
        try:
            with (ledger / "native-receipts.lock").open("a") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    continue
                publish_jobs(
                    directory, deployment, ledger, execution, settle_market=settle_market, owner=owner
                )
        except native_chain.IsolationViolation:
            raise
        except (
            OSError,
            KeyError,
            TypeError,
            ValueError,
            RuntimeError,
            sqlite3.Error,
            subprocess.SubprocessError,
        ) as error:
            failed += 1
            logging.warning("Private delivery paused for %s: %s", owner, type(error).__name__)
    return failed
