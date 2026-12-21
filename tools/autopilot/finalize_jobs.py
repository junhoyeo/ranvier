#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only private-chain finalizer for already proven Autopilot trades.

This tool never signs, estimates, or broadcasts a transaction.  It authenticates
the pre-existing registry record and private-market settlement independently
against one stored GRANDPA checkpoint, then writes one sanitized final result.
It is intentionally separate from the proving and settlement workers.
"""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile
import time


import finality
import fleet_worker
from browser_evidence import browser_evidence
from market_code import capture_code
from market_state import capture_state
from native_market import checked_market
from native_receipts import (
    KEYS,
    Chain,
    check,
    checked_board,
    statement,
)
import capture_grandpa as grandpa
from proof_worker import atomic_json, sha256
from native_queue import identity
import native_chain
import policy
from engine import PROFILE


POLL_SECONDS = 15
TAG = re.compile(r"[0-9a-f]{64}")


def load(path: Path):
    if path.is_symlink():
        raise ValueError(f"refusing symlink: {path}")
    return json.loads(path.read_text())


def final_path(data: Path, kind: str, tag: str) -> Path:
    return data / "native-market" / kind / f"{tag}.finalized.json"


def checkpoint_ok(path: Path):
    meta = load(path / "capture.json")
    export = path / "export.bin"
    check(export.is_file() and not export.is_symlink(), "checkpoint export is missing")
    history = grandpa.parse_export(export.read_bytes())
    check(
        history
        and history[0]["parent"] == grandpa.GENESIS
        and meta["genesis"] == grandpa.GENESIS
        and history[-1]["hash"] == meta["finalized_head"]
        and history[-1]["number"] == meta["finalized_number"],
        "Wrong checkpoint identity",
    )
    return history


def job_sources(data: Path, kind: str):
    # create=False means the finalizer cannot manufacture execution jobs.
    for _, job in policy.ordered_jobs(data, execution=kind == "execution", create=False):
        if job.get("kind") == kind:
            yield job


def archive_for_job(data: Path, job: dict) -> dict:
    """Reconstruct the archive shape accepted by ``verify.statement``."""
    tag = job.get("id")
    check(isinstance(tag, str) and TAG.fullmatch(tag), "invalid job id")
    manifest = load(data / "evidence" / tag / "proof-input.json")
    check(
        manifest.get("id") == tag and manifest.get("profile", {}).get("kind") == PROFILE,
        "wrong evidence",
    )
    artifacts = manifest.get("artifacts")
    check(isinstance(artifacts, dict), "evidence artifact manifest is missing")
    return {**job, "profile": PROFILE, "artifacts": artifacts}


def verified_job(data: Path, kind: str, job: dict):
    tag = job.get("id")
    check(isinstance(tag, str) and TAG.fullmatch(tag), "invalid job id")
    if job.get("status") != "proven":
        return None
    archive = archive_for_job(data, job)
    values, _proof, move_tx = statement(archive, kind, KEYS[kind])
    digest = hashlib.sha256(values).hexdigest()
    check(move_tx == job.get("txHash"), "job Move transaction mismatch")

    record = data / "native-records" / kind / f"{tag}.json"
    market = data / "native-market" / kind / f"{tag}.json"
    included_path, settled_path = (
        record.with_suffix(".included.json"),
        market.with_suffix(".settled.json"),
    )
    if not included_path.is_file() or not settled_path.is_file():
        return None
    included, settled = load(included_path), load(settled_path)
    check(
        included.get("kind") == kind
        and included.get("transaction") == move_tx
        and included.get("statementSha256") == digest
        and included.get("programKey") == KEYS[kind],
        "registry receipt does not bind this proven job",
    )
    check(
        settled.get("kind") == kind
        and settled.get("transaction") == move_tx
        and settled.get("statementSha256") == digest
        and settled.get("registry") == included.get("registry")
        and isinstance(settled.get("txHash"), str),
        "market receipt does not bind this registry/job",
    )
    return tag, archive, values, digest, move_tx, record, market, included, settled


def capture_checkpoint(chain, workspace: Path, minimum: int) -> Path | None:
    # The dev node retains checkpoints every 512 blocks. Export once per
    # boundary for all wallets and publish the directory atomically.
    required = ((minimum + 511) // 512) * 512
    checkpoint = workspace / str(required)
    if checkpoint.is_dir():
        return checkpoint
    head = chain.node.rpc("chain_getFinalizedHead")
    if int(chain.node.rpc("chain_getHeader", head)["number"], 16) < required:
        return None
    workspace.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=workspace) as tmp:
        folder = Path(tmp) / "history"
        try:
            native_chain.live.capture(chain.directory, folder, required, [], node=chain.node)
        except ValueError as error:
            if "no stored justification" in str(error):
                return None
            raise
        checkpoint_ok(folder)
        folder.rename(checkpoint)
    return checkpoint


def authenticate_one(
    chain_dir: Path,
    deployment: Path,
    data: Path,
    kind: str,
    verifier: Path,
    checkpoint: Path | None,
    job: dict,
    cache: Path,
    trie_verifier: Path | None = None,
):
    candidate = verified_job(data, kind, job)
    if candidate is None:
        return "not-yet-settled"
    (
        tag,
        archive_value,
        values,
        digest,
        move_tx,
        record,
        market_receipt,
        included,
        settled,
    ) = candidate
    output = final_path(data, kind, tag)
    if output.exists():
        prior = load(output)
        check(
            prior.get("status") == "finalized-private"
            and prior.get("kind") == kind
            and prior.get("transaction") == move_tx
            and prior.get("statementSha256") == digest
            and prior.get("registryTxHash") == included["txHash"]
            and prior.get("marketTxHash") == settled["txHash"]
            and prior.get("number", 0) >= settled["block"]
            and load(deployment / "board.json")["contractAddress"] == included["registry"],
            "existing final result conflicts with job",
        )
        if trie_verifier is None or ("marketProof" in prior and "browserEvidence" in prior):
            return "already-finalized"
    chain = Chain(chain_dir)
    if checkpoint is None:
        checkpoint = capture_checkpoint(chain, cache, settled["block"])
        if checkpoint is None:
            return "awaiting-justification"
    history = checkpoint_ok(checkpoint)
    check(0 < included["block"] < settled["block"] <= len(history), "Checkpoint does not cover settlement")
    _, registry, _, _ = checked_board(chain, deployment, kind)
    check(registry == included["registry"], "Registry deployment changed")
    market, _ = checked_market(chain, data, registry, archive_value, values)
    check(market == settled["market"], "Settlement used a different market")
    workspace = data / "native-market" / kind / ".finality" / tag
    workspace.mkdir(mode=0o700, parents=True, exist_ok=True)
    archive = workspace / "proven-job.json"
    atomic_json(archive, archive_value)
    captures = (("registry", record, registry, included), ("market", market_receipt, market, settled))
    verified = {}
    for name, mined, target, summary in captures:
        capture = workspace / (name + "-capture.json")
        with tempfile.TemporaryDirectory(dir=workspace) as temp:
            if not capture.exists():
                staged = Path(temp) / "capture.json"
                finality.capture(chain_dir, mined, staged)
                staged.rename(capture)
            # Intermediate verification output may be incomplete after a crash.
            # Recheck both transactions against this exact export before publishing.
            out = Path(temp) / "verified"
            actual = finality.authenticate(
                argparse.Namespace(
                    mined=mined,
                    archive=archive,
                    capture=capture,
                    finality=checkpoint,
                    out=out,
                    registry=target if name == "registry" else None,
                    market=target if name == "market" else None,
                    kind=kind,
                    verifier=verifier,
                ),
                expected_checkpoint=history[-1]["hash"],
            )
            check(
                actual["transaction_hash"] == summary["txHash"]
                and actual["ethereum_block_hash"] == summary["blockHash"]
                and actual["block_hash"] == history[summary["block"] - 1]["hash"],
                "Authenticated event differs from the job or checkpoint",
            )
            verified[name] = actual
    result = {
        "status": "finalized-private",
        "kind": kind,
        "transaction": move_tx,
        "statementSha256": digest,
        "registryTxHash": included["txHash"],
        "marketTxHash": settled["txHash"],
        "checkpoint": history[-1]["hash"],
        "number": history[-1]["number"],
        "registryBlockHash": verified["registry"]["block_hash"],
        "marketBlockHash": verified["market"]["block_hash"],
    }
    if trie_verifier is not None:
        witnesses = {}
        for name, fetch in (("state", capture_state), ("code", capture_code)):
            path = workspace / (name + ".json")
            witnesses[name] = (
                load(path) if path.exists() else fetch(chain.node, included, settled, archive_value)
            )
        result["marketProof"] = finality.verify_market(
            witnesses, included, settled, archive_value, verified, trie_verifier
        )
        for name, witness in witnesses.items():
            atomic_json(workspace / (name + ".json"), witness)
        bundle = browser_evidence(workspace, checkpoint, history, result, witnesses)
        result["browserEvidence"] = None
        if bundle is not None:
            path = output.with_name(tag + ".browser.json")
            atomic_json(path, bundle)
            result["browserEvidence"] = sha256(path)
    atomic_json(output, result)
    print(json.dumps(result, sort_keys=True), flush=True)
    return "finalized"


def service_data(data, args):
    wallet = identity(data, data.name) if args.fleet else None
    for job in job_sources(data, args.kind):
        if wallet:
            check(
                all(
                    job["event"][side][key] == value
                    for side in ("before", "after")
                    for key, value in wallet.items()
                ),
                "Job belongs to another wallet",
            )
        state = authenticate_one(
            args.chain,
            args.deployment,
            data,
            args.kind,
            args.verifier,
            args.checkpoint,
            job,
            args.data / ".private-checkpoints",
            args.trie_verifier,
        )
        if state in ("not-yet-settled", "awaiting-justification"):
            return


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("chain", type=Path, metavar="CHAIN")
    parser.add_argument("deployment", type=Path, metavar="DEPLOYMENT")
    parser.add_argument("data", type=Path, metavar="DATA")
    parser.add_argument("--kind", choices=KEYS, required=True)
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--trie-verifier", type=Path, help="Also prove balances and deployed contract code")
    parser.add_argument("--fleet", action="store_true")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--checkpoint", type=Path)
    args = parser.parse_args()
    args.chain = args.chain.resolve(strict=True)
    args.deployment = args.deployment.resolve(strict=True)
    args.verifier = args.verifier.resolve(strict=True)
    if args.trie_verifier:
        args.trie_verifier = args.trie_verifier.resolve(strict=True)
        check(
            args.trie_verifier.is_file() and os.access(args.trie_verifier, os.X_OK),
            "trie verifier must be executable",
        )
    check(
        args.verifier.is_file() and os.access(args.verifier, os.X_OK),
        "frontier verifier must be executable",
    )
    if args.checkpoint:
        args.checkpoint = args.checkpoint.resolve(strict=True)
        checkpoint_ok(args.checkpoint)
    check(not args.data.is_symlink(), "Refusing linked data directory")
    args.data = args.data.resolve(strict=True)
    check(args.fleet == (args.data / "vaults").is_dir(), "Use --fleet only on a wallet gateway")
    check(
        args.data.is_dir() and not args.data.is_symlink(),
        "DATA must be a real directory",
    )
    os.umask(0o077)
    with (args.data / "finalize-jobs.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        while True:
            tenants = [entry[1] for entry in fleet_worker.discover(args.data)] if args.fleet else [args.data]
            failures = 0
            for data in tenants:
                try:
                    service_data(data, args)
                except native_chain.IsolationViolation:
                    raise
                except (
                    OSError,
                    KeyError,
                    IndexError,
                    ValueError,
                    TypeError,
                    RuntimeError,
                    sqlite3.Error,
                    subprocess.SubprocessError,
                ) as error:
                    failures += 1
                    print(f"Private receipt verification failed: {type(error).__name__}", flush=True)
                    if args.once and not args.fleet:
                        raise
            if args.once:
                raise SystemExit(1 if failures else 0)
            time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
