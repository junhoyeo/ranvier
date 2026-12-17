#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fair, single-prover scheduler for isolated Autopilot engine directories.

Only real directories below ``DATA/vaults/<40 lowercase hex>/`` are discovered.
Each directory remains an unmodified single-owner Engine data directory; this
adapter calls ``policy.ordered_jobs`` and ``policy.process`` rather than
interpreting or rewriting jobs itself.  It deliberately owns no wallet or
deployment configuration beyond policy.py's loopback-only Anvil adapter.
"""

import argparse
from contextlib import closing
import fcntl
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import time

import policy

OWNER = re.compile(r"[0-9a-f]{40}")


def log(root: Path, event: str, **fields) -> None:
    """Append compact operational evidence outside tenant volumes."""
    entry = {"time": int(time.time()), "event": event, **fields}
    path = root / "fleet-worker.jsonl"
    with path.open("a", encoding="utf-8") as out:
        out.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")
        out.flush()
        os.fsync(out.fileno())


def reject_link(path: Path, label: str) -> None:
    if path.is_symlink():
        raise ValueError(f"{label} must not be a symlink")


def tenant_owner(directory: Path) -> str | None:
    """Read enough immutable engine identity to prevent cross-vault scheduling."""
    db = directory / "autopilot.sqlite"
    reject_link(db, "autopilot.sqlite")
    if not db.is_file():
        raise ValueError("autopilot.sqlite missing")
    try:
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
            row = conn.execute("SELECT state FROM vault WHERE singleton=1").fetchone()
    except sqlite3.Error as error:
        raise ValueError("cannot read tenant SQLite") from error
    if not row:
        raise ValueError("tenant vault state missing")
    try:
        owner = json.loads(row[0])["owner"]
    except (KeyError, TypeError, json.JSONDecodeError) as error:
        raise ValueError("tenant owner state malformed") from error
    if owner is None:
        return None  # A login does not grant trading permission.
    if not isinstance(owner, str) or not re.fullmatch(r"0x[0-9a-f]{40}", owner):
        raise ValueError("tenant owner absent or malformed")
    return owner[2:]


def discover(root: Path):
    """Yield safe tenants in stable owner order without following any link."""
    vaults = root / "vaults"
    if vaults.is_symlink():
        raise ValueError("vaults directory must not be a symlink")
    if not vaults.exists():
        return []
    if not vaults.is_dir():
        raise ValueError("vaults must be a directory")
    result = []
    for directory in sorted(vaults.iterdir(), key=lambda value: value.name):
        if directory.is_symlink() or not directory.is_dir() or not OWNER.fullmatch(directory.name):
            log(root, "tenant-rejected", path=str(directory), reason="invalid-name-or-link")
            continue
        try:
            owner = tenant_owner(directory)
            if owner is None:
                continue
            if owner != directory.name:
                raise ValueError("directory owner does not match SQLite vault owner")
            # An optional externally-created descriptor is identity-only.  It
            # cannot point at a different directory or change policy arguments.
            manifest = directory / "fleet-manifest.json"
            if manifest.exists():
                reject_link(manifest, "fleet manifest")
                value = json.loads(manifest.read_text())
                if value != {"owner": "0x" + owner}:
                    raise ValueError("fleet manifest does not match tenant owner")
            result.append((owner, directory))
        except (OSError, ValueError, json.JSONDecodeError) as error:
            log(root, "tenant-rejected", path=str(directory), reason=str(error))
    return result


def eligible(directory: Path, args):
    """Return only the tenant's first unfinished job; predecessors gate it."""
    try:
        for path, row in policy.ordered_jobs(directory, execution=args.execution):
            settlement = row.get("settlement", {})
            done = row.get("status") == "proven" and (
                not args.rpc or settlement.get("status") == "settled-local"
            )
            if done:
                continue
            if policy.needs_recovery(row, args):
                return path, None
            if (
                row.get("status") in ("failed", "recording")
                or settlement.get("status") == "check-local-chain"
            ):
                return None, f"predecessor requires reconciliation: {path.name}"
            return path, None
    except (OSError, ValueError, KeyError, sqlite3.Error) as error:
        return None, f"job discovery failed: {error}"
    return None, None


def tenant_lock(directory: Path):
    """Coordinate with policy.py using its lock name; nonblocking means backpressure."""
    handle = (directory / "policy-worker.lock").open("a")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        return None
    return handle


def service(owner: str, directory: Path, args, root: Path) -> bool:
    try:
        lease = tenant_lock(directory)
    except OSError as exc:
        log(root, "tenant-backpressure", owner=owner, reason=str(exc))
        return False
    if lease is None:
        log(root, "tenant-backpressure", owner=owner, reason="tenant-worker-lock-held")
        return False
    try:
        path, blocked = eligible(directory, args)
        if blocked:
            log(root, "tenant-backpressure", owner=owner, reason=blocked)
            return False
        if path is None:
            return False
        tenant_args = argparse.Namespace(**vars(args))
        tenant_args.data = directory
        log(root, "job-start", owner=owner, job=path.name)
        # This is the sole proof invocation site.  Calls are synchronous, so a
        # fleet process can never start two CPU proofs at the same time.
        recovered = policy.process(path, tenant_args)
        if recovered:
            log(root, "settlement-recovered", owner=owner, job=path.name, transaction=recovered)
        log(root, "job-returned", owner=owner, job=path.name)
        return True
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        log(root, "tenant-backpressure", owner=owner, reason=str(error))
        return False
    finally:
        fcntl.flock(lease, fcntl.LOCK_UN)
        lease.close()


def round_robin(root: Path, args, cursor: int = 0) -> tuple[bool, int]:
    tenants = discover(root)
    if not tenants:
        return False, 0
    # A full rotation gives every tenant one chance before the first one can
    # receive another expensive proof slot.
    count, progressed = len(tenants), False
    for offset in range(count):
        index = (cursor + offset) % count
        owner, directory = tenants[index]
        progressed = service(owner, directory, args, root) or progressed
    return progressed, (cursor + 1) % count


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True, help="fleet root containing vaults/<owner>/")
    parser.add_argument("--binary", type=Path, default=policy.NATIVE)
    parser.add_argument("--runner", type=Path)
    parser.add_argument("--elf", type=Path)
    parser.add_argument("--execution", action="store_true")
    parser.add_argument("--rpc", help="optional loopback Anvil RPC, as in policy.py")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--prepare-only", action="store_true")
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    args = parser.parse_args()
    if args.data.is_symlink() or not args.data.is_dir() or args.poll_seconds <= 0:
        parser.error("--data must be a real directory and --poll-seconds must be positive")
    args.data = args.data.resolve(strict=True)
    name = "autopilot-execution" if args.execution else "autopilot-policy"
    args.runner = args.runner or policy.ROOT / "target" / name / name
    args.elf = args.elf or policy.ROOT / "target" / name / ("ranvier-" + name)
    if not args.prepare_only and not (args.runner.is_file() and args.elf.is_file()):
        parser.error("Pass the locally built --runner and --elf")
    os.umask(0o077)
    cursor = 0
    with (args.data / "fleet-worker.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        log(args.data, "fleet-start", execution=args.execution, prepareOnly=args.prepare_only)
        while True:
            _, cursor = round_robin(args.data, args, cursor)
            if args.once or args.prepare_only:
                return
            time.sleep(args.poll_seconds)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
