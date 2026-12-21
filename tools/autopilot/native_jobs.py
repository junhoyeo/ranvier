# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Local-only Miner/Validator handoff for immutable RVNM replay inputs.

This is deliberately not a network protocol or incentive mechanism.  A job
only identifies four sealed RVNM frames and a deadline.  A worker signs a
digest of its locally reproduced replay result.  A validator independently
replays the same frames and accepts one valid result exactly once.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time

from eth_account import Account
from eth_account.messages import encode_defunct

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from native_frames import check_replay, order_digest  # noqa: E402

FILES = ("parent.bcs", "batch.bcs", "instance.bin", "expected.bin")
DOMAIN = b"Ranvier RVNM worker result v1\0"
SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
CREATE TABLE IF NOT EXISTS leases(job TEXT PRIMARY KEY, worker TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS accepted(job TEXT PRIMARY KEY, result_digest TEXT NOT NULL, worker TEXT NOT NULL, accepted_at INTEGER NOT NULL);
"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return "0x" + hashlib.sha256(canonical(value)).hexdigest()


def raw_hex(value, size=None):
    require(isinstance(value, str) and re.fullmatch(r"0x[0-9a-f]{64}", value), "invalid digest")
    data = bytes.fromhex(value[2:])
    if size is not None:
        require(len(data) == size, "invalid field size")
    return data


def address(value):
    require(isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{40}", value), "invalid worker address")
    return value.lower()


def atomic_new(path: Path, contents: bytes):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        with path.open("xb") as stream:
            stream.write(contents)
    except FileExistsError:
        require(path.read_bytes() == contents, "immutable file already differs")


def input_manifest(directory: Path):
    require(directory.is_dir() and not directory.is_symlink(), "input directory must be a real directory")
    directory = directory.resolve()
    entries = {}
    for name in FILES:
        path = directory / name
        require(path.is_file() and not path.is_symlink(), f"missing immutable input: {name}")
        entries[name] = "0x" + hashlib.sha256(path.read_bytes()).hexdigest()
    expected = (directory / "expected.bin").read_bytes()
    require(expected[:6] == b"RVNM\x01\x04", "not an RVNM expected frame")
    count = int.from_bytes(expected[6:8], "big")
    require(1 <= count <= 16 and len(expected) == 112 + 117 * count, "bad RVNM expected frame")
    instance = "0x" + expected[8:40].hex()
    require(
        (directory / "instance.bin").read_bytes() == expected[8:40],
        "instance frame differs from expected statement",
    )
    return {
        "path": str(directory),
        "files": entries,
        "instance": instance,
        "count": count,
        "preRoot": "0x" + expected[48:80].hex(),
        "postRoot": "0x" + expected[80:112].hex(),
        "orderDigest": order_digest(expected),
    }


def job_path(jobs: Path, job_id: str):
    raw_hex(job_id)
    return jobs / "jobs" / (job_id[2:] + ".json")


def load_job(jobs: Path, job_id: str):
    path = job_path(jobs, job_id)
    require(path.is_file() and not path.is_symlink(), "unknown job")
    job = json.loads(path.read_bytes())
    require(
        job["id"] == job_id
        and digest({k: job[k] for k in ("kind", "instance", "window", "deadline", "input")}) == job_id,
        "job identifier does not bind contents",
    )
    return job


def database(jobs: Path):
    jobs.mkdir(mode=0o700, parents=True, exist_ok=True)
    conn = sqlite3.connect(jobs / "native-jobs.sqlite", timeout=30)
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(SCHEMA)
    return conn


def result_statement(job, worker, replay):
    return {
        "kind": "ranvier-rvnm-worker-result-v1",
        "job": job["id"],
        "instance": job["instance"],
        "deadline": job["deadline"],
        "worker": address(worker),
        "window": job["window"],
        "inputs": job["input"]["files"],
        "result": replay,
        "resultDigest": digest(replay),
    }


def sign_statement(statement, key):
    message = encode_defunct(primitive=DOMAIN + bytes.fromhex(digest(statement)[2:]))
    signed = Account.sign_message(message, key)
    return "0x" + signed.signature.hex()


def recover_statement(statement, signature):
    require(
        isinstance(signature, str) and re.fullmatch(r"0x[0-9a-fA-F]{130}", signature),
        "invalid worker signature",
    )
    message = encode_defunct(primitive=DOMAIN + bytes.fromhex(digest(statement)[2:]))
    return Account.recover_message(message, signature=signature).lower()


def check_inputs(job):
    manifest = input_manifest(Path(job["input"]["path"]))
    require(manifest == job["input"], "job inputs were replaced")
    return manifest


def replay(binary, job):
    check_inputs(job)
    directory = Path(job["input"]["path"])
    expected = (directory / "expected.bin").read_bytes()
    value = check_replay(str(Path(binary).resolve()), directory, expected)
    require(
        set(value) == {"preRoot", "postRoot", "version", "count", "outputHashes", "txHashes"},
        "unexpected replay output",
    )
    return value


def command_export(args):
    jobs, manifest = Path(args.jobs).resolve(), input_manifest(Path(args.input))
    now = args.now if args.now is not None else int(time.time())
    require(args.deadline > now, "deadline must be in the future")
    window = args.window or f"{manifest['preRoot']}:{manifest['postRoot']}"
    job = {
        "kind": "ranvier-rvnm-replay-v1",
        "instance": manifest["instance"],
        "window": window,
        "deadline": args.deadline,
        "input": manifest,
    }
    job_id = digest(job)
    job["id"] = job_id
    atomic_new(job_path(jobs, job_id), canonical(job))
    print(json.dumps(job, separators=(",", ":")))


def command_lease(args):
    jobs, now = Path(args.jobs).resolve(), args.now if args.now is not None else int(time.time())
    job = load_job(jobs, args.job)
    worker = address(args.worker)
    require(now < job["deadline"], "job deadline passed")
    require(args.until > now and args.until <= job["deadline"], "invalid lease expiry")
    with database(jobs) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT worker,expires FROM leases WHERE job=?", (job["id"],)).fetchone()
        require(row is None or row[1] < now or row[0] == worker, "job leased by another worker")
        conn.execute(
            "INSERT OR REPLACE INTO leases(job,worker,expires) VALUES(?,?,?)", (job["id"], worker, args.until)
        )
    print(json.dumps({"job": job["id"], "worker": worker, "leaseUntil": args.until}, separators=(",", ":")))


def command_execute(args):
    jobs, now = Path(args.jobs).resolve(), args.now if args.now is not None else int(time.time())
    job = load_job(jobs, args.job)
    key = sys.stdin.readline(68).strip()
    worker = Account.from_key(key).address.lower()
    require(now < job["deadline"], "job deadline passed")
    with database(jobs) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT worker,expires FROM leases WHERE job=?", (job["id"],)).fetchone()
        require(row is not None and row[0] == worker and row[1] >= now, "active lease required")
    value = replay(args.binary, job)
    statement = result_statement(job, worker, value)
    signed = {"statement": statement, "signature": sign_statement(statement, key)}
    path = jobs / "results" / job["id"][2:] / (worker[2:] + ".json")
    atomic_new(path, canonical(signed))
    print(
        json.dumps(
            {
                "job": job["id"],
                "worker": worker,
                "result": str(path),
                "outputDigest": statement["resultDigest"],
            },
            separators=(",", ":"),
        )
    )


def command_validate(args):
    jobs, now = Path(args.jobs).resolve(), args.now if args.now is not None else int(time.time())
    job = load_job(jobs, args.job)
    candidate = json.loads(Path(args.result).read_bytes())
    try:
        statement, signature = candidate["statement"], candidate["signature"]
        worker = recover_statement(statement, signature)
        require(statement["worker"] == worker, "signature worker mismatch")
        require(statement == result_statement(job, worker, statement["result"]), "result does not bind job")
        require(now < job["deadline"], "late result")
        actual = replay(args.binary, job)
        require(actual == statement["result"], "worker replay differs from validator replay")
        with database(jobs) as conn:
            conn.execute("BEGIN IMMEDIATE")
            lease = conn.execute("SELECT worker,expires FROM leases WHERE job=?", (job["id"],)).fetchone()
            require(
                lease is not None and lease[0] == worker and lease[1] >= now,
                "result has no active matching lease",
            )
            prior = conn.execute("SELECT result_digest FROM accepted WHERE job=?", (job["id"],)).fetchone()
            require(prior is None, "job already accepted")
            conn.execute(
                "INSERT INTO accepted(job,result_digest,worker,accepted_at) VALUES(?,?,?,?)",
                (job["id"], statement["resultDigest"], worker, now),
            )
        outcome = {"accepted": True, "weight": 1, "outputDigest": statement["resultDigest"], "worker": worker}
    except (ValueError, KeyError, TypeError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        outcome = {"accepted": False, "weight": 0, "outputDigest": None, "reason": str(error)}
    print(json.dumps(outcome, separators=(",", ":")))


def parser():
    root = argparse.ArgumentParser(description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)
    export = commands.add_parser("export")
    export.add_argument("--jobs", required=True)
    export.add_argument("--input", required=True)
    export.add_argument("--deadline", type=int, required=True)
    export.add_argument("--window")
    export.add_argument("--now", type=int)
    export.set_defaults(func=command_export)
    lease = commands.add_parser("lease")
    lease.add_argument("--jobs", required=True)
    lease.add_argument("--job", required=True)
    lease.add_argument("--worker", required=True)
    lease.add_argument("--until", type=int, required=True)
    lease.add_argument("--now", type=int)
    lease.set_defaults(func=command_lease)
    execute = commands.add_parser("execute")
    execute.add_argument("--jobs", required=True)
    execute.add_argument("--job", required=True)
    execute.add_argument("--binary", required=True)
    execute.add_argument("--now", type=int)
    execute.set_defaults(func=command_execute)
    validate = commands.add_parser("validate")
    validate.add_argument("--jobs", required=True)
    validate.add_argument("--job", required=True)
    validate.add_argument("--result", required=True)
    validate.add_argument("--binary", required=True)
    validate.add_argument("--now", type=int)
    validate.set_defaults(func=command_validate)
    return root


def main():
    try:
        args = parser().parse_args()
        args.func(args)
    except (ValueError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        print(json.dumps({"ok": False, "error": str(error)}, separators=(",", ":")))
        raise SystemExit(2)


if __name__ == "__main__":
    main()
