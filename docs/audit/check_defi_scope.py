#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check the recorded DeFi review inputs against local Git commits; do not fetch or build."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = Path(__file__).with_name("defi-review-inputs.json")
GROUPS = ("source", "reference_only")
OID = re.compile(r"[0-9a-f]{40}")


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key in scope manifest")
    return obj


def git(*args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "--literal-pathspecs", "-C", ROOT, *args],
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""},
    )


def resolve(rev, kind):
    return git("rev-parse", "--verify", "--end-of-options", f"{rev}^{{{kind}}}").decode().strip()


def entries_at(commit, paths):
    raw = git("ls-tree", "-z", "--full-tree", commit, "--", *paths)
    found = {}
    for row in raw.split(b"\0"):
        if row:
            meta, name = row.split(b"\t", 1)
            mode, kind, oid = meta.decode().split()
            found[name.decode()] = (mode, kind, oid)
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", metavar="REV", help="also compare this commit against the recorded paths")
    args = parser.parse_args()
    pins = json.loads(MANIFEST.read_bytes(), object_pairs_hook=unique)
    if not isinstance(pins, dict) or set(pins) != {"baseline", "root_tree", *GROUPS}:
        raise ValueError("unexpected scope manifest fields")
    groups = {k: pins[k] for k in GROUPS}
    if not all(isinstance(v, dict) and v for v in groups.values()):
        raise ValueError("both scope groups must name paths")
    rows = [(kind, path, oid) for kind, entries in groups.items() for path, oid in entries.items()]
    paths = {path for _, path, _ in rows}
    if any(part in ("", ".", "..") for path in paths for part in path.split("/")):
        raise ValueError("scope paths must be repository-relative")
    if len(paths) != len(rows) or any(parent.as_posix() in paths for p in paths for parent in Path(p).parents):
        raise ValueError("overlapping scope paths")
    oids = [pins["baseline"], pins["root_tree"], *(oid for _, _, oid in rows)]
    if not all(isinstance(oid, str) and OID.fullmatch(oid) for oid in oids):
        raise ValueError("scope requires full Git object IDs")
    baseline = pins["baseline"]
    if resolve(baseline, "commit") != baseline or resolve(baseline, "tree") != pins["root_tree"]:
        raise ValueError("baseline commit or root tree does not match the manifest")
    recorded = entries_at(baseline, sorted(paths))
    for kind, path, oid in rows:
        if path not in recorded or recorded[path][1] not in ("blob", "tree") or recorded[path][2] != oid:
            raise ValueError(f"baseline {kind} path {path} is missing or differs from {oid}")
    print(f"Baseline {baseline}: {len(pins['source'])} source and {len(pins['reference_only'])} reference paths match")
    if args.candidate is not None:
        candidate = resolve(args.candidate, "commit")
        actual = entries_at(candidate, sorted(paths))
        changed = [f"{kind} {path}: {'changed' if path in actual else 'missing'}"
                   for kind, path, _ in rows if actual.get(path) != recorded[path]]
        if changed:
            raise ValueError(f"candidate {candidate} differs:\n" + "\n".join(changed))
        print(f"Candidate {candidate}: listed path identities match")
    print("Committed path identities only; not dependency discovery, executable identity or audit approval.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        raise SystemExit(str(exc))
