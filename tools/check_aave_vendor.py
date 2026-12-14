#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare the committed Aave vendor subset to its pinned public Git source, offline."""

import argparse
import difflib
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PIN = "919362ba93c6291b25a31282b25d3def6e6357b9"
VENDOR = "move-vendor/aave"
PATCH = "MANIFEST-ADAPTATIONS.diff"
PACKAGES = ("aave-config", "aave-math", "aave-acl", "aave-oracle", "aave-pool", "aave-mock-underlyings")
LOCAL_ONLY = {
    "README.md", "aave-pool/tests/local_lifecycle_tests.move", "local-feeds/Move.toml",
    "local-feeds/sources/registry.move", "local-feeds/sources/router.move", "local-feeds/tests/registry_tests.move",
}


def git(repo, *args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "--literal-pathspecs", "-C", repo, *args],
        env={**os.environ, "GIT_ALLOW_PROTOCOL": "", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"},
    )


def tree(repo, rev, *paths):
    entries = {}
    for row in git(repo, "ls-tree", "-r", "-z", "--full-tree", rev, "--", *paths).split(b"\0"):
        if row:
            metadata, path = row.split(b"\t", 1)
            entries[path.decode()] = tuple(metadata.decode().split())  # mode, type, Git ID
    return entries


def original_entries(upstream):
    original = tree(upstream, PIN, "LICENSE")
    if "LICENSE" not in original:
        raise ValueError("missing pinned upstream LICENSE")
    for pkg in PACKAGES:
        prefix = "aave-core" if pkg == "aave-pool" else f"aave-core/{pkg}"
        paths = [f"{prefix}/{part}" for part in ("Move.toml", "sources", "tests")]
        for path, entry in tree(upstream, PIN, *paths).items():
            original[pkg + "/" + path.removeprefix(prefix + "/")] = entry
    return original


def manifest_delta(path, old_id, new_id, upstream):
    old = git(upstream, "cat-file", "blob", old_id)
    new = git(ROOT, "cat-file", "blob", new_id)
    if not all(data.endswith(b"\n") for data in (old, new)):
        raise ValueError(f"expected LF-terminated manifests: {path}")
    a, b = f"a/{path}", f"b/{path}"
    hunks = difflib.unified_diff(old.decode().splitlines(keepends=True), new.decode().splitlines(keepends=True),
                                 a, b, n=0)
    return f"diff --git {a} {b}\nindex {old_id}..{new_id} 100644\n" + "".join(hunks)


def verify(upstream, candidate, emit):
    if git(upstream, "rev-parse", "--verify", PIN + "^{commit}").decode().strip() != PIN:
        raise ValueError("upstream must contain the exact pinned commit")
    commit = git(ROOT, "rev-parse", "--verify", "--end-of-options", f"{candidate}^{{commit}}").decode().strip()
    original = original_entries(upstream)
    local = {p.removeprefix(VENDOR + "/"): e for p, e in tree(ROOT, commit, VENDOR).items()}
    for name in LOCAL_ONLY:
        if name in original or local.pop(name, ())[:2] != ("100644", "blob"):
            raise ValueError(f"missing or unexpected first-party file: {name}")
    recorded = local.pop(PATCH, None)
    if recorded is not None and recorded[:2] != ("100644", "blob"):
        raise ValueError(f"not a regular file: {PATCH}")
    differing_paths = local.keys() ^ original.keys()
    if differing_paths:
        raise ValueError("missing or extra vendored paths: " + ", ".join(sorted(differing_paths)))
    manifests = [f"{pkg}/Move.toml" for pkg in PACKAGES]
    for path, expected in original.items():
        if expected[1] != "blob" or expected[0] not in ("100644", "100755"):
            raise ValueError(f"not a regular upstream file: {path}")
        if path in manifests:
            if local[path][:2] != ("100644", "blob") or expected[:2] != local[path][:2]:
                raise ValueError(f"manifest mode/type differs: {path}")
        elif local[path] != expected:
            raise ValueError(f"differs from pinned upstream: {path}")
    changed = [path for path in manifests if original[path] != local[path]]
    patch = "".join(manifest_delta(p, original[p][2], local[p][2], upstream) for p in changed).encode()
    if emit:
        sys.stdout.buffer.write(patch)
        return
    if recorded is None or git(ROOT, "cat-file", "blob", recorded[2]) != patch:
        raise ValueError(f"review {PATCH}: recorded patch is missing or differs")
    sources = sum("/sources/" in p for p in original)
    tests = sum("/tests/" in p for p in original)
    print(f"upstream {PIN} / candidate {commit}: {sources} upstream source and {tests} test files and LICENSE match; "
          f"{len(changed)} manifest diffs match {PATCH}")
    print("Committed Git provenance only; local additions, compilation, runtime behavior and legal review are separate.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True, help="local Git repo containing the pinned Aave commit")
    parser.add_argument("--candidate", default="HEAD", help="committed Ranvier revision; working edits are not read")
    parser.add_argument("--emit-manifest-diff", action="store_true", help="print the manifest delta instead of checking the recorded patch")
    args = parser.parse_args()
    try:
        verify(args.upstream, args.candidate, args.emit_manifest_diff)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        raise SystemExit(str(exc))
