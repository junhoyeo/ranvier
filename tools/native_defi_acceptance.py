#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Replay a clmm_rollback export through independent durable and HTTP ledgers."""
import argparse
import contextlib
import hashlib
import json
import tempfile
from pathlib import Path

if not __debug__:
    raise RuntimeError("native DeFi acceptance requires Python assertions; do not use -O or PYTHONOPTIMIZE")

from native_http_acceptance import distinct_ports, read, run, service


def check(receipt, fixtures, n):
    batch = fixtures / f"batch-{n}.bcs"
    expected = (fixtures / f"output-{n}.bcs").read_bytes()
    assert receipt["parent"] == read(fixtures / f"head-{n}.json")
    assert receipt["head"] == read(fixtures / f"head-{n + 1}.json")
    assert bytes(receipt["outputs_bcs"]) == expected
    assert receipt["outputs_digest"] == hashlib.sha3_256(expected).hexdigest()
    assert receipt["batch_digest"] == hashlib.sha3_256(batch.read_bytes()).hexdigest()


def exercise(binary, fixtures, tmp, require_upgrade):
    admin = binary.with_name("ranvier-native-ledger")
    anchor, parent = fixtures / "anchor.json", fixtures / "parent.bcs"
    steps = read(fixtures / "steps.json")
    publications = [s for s in steps if s["function"] == "stage_code_chunk_and_publish_to_account"]
    swaps = [s for s in steps if s["function"] == "swap"]
    expected_count = 3 if require_upgrade else 1
    assert len(publications) == expected_count
    assert len(swaps) == (2 if require_upgrade else 1)
    assert len({step["sender"] for step in publications}) == 1
    assert len({step["sender"] for step in swaps}) == 1
    assert publications[0]["sender"] != swaps[0]["sender"]
    db = tmp / "direct.sqlite"
    run(admin, "init", db, anchor, parent)
    for n in range(len(steps)):
        out = run(admin, "submit", db, anchor, fixtures / f"head-{n}.json", f"step-{n}",
                  fixtures / f"batch-{n}.bcs", "parallel_only", "2")
        check(json.loads(out.stdout)["receipt"], fixtures, n)
    direct = tmp / "direct.bcs"
    run(admin, "snapshot", db, anchor, direct)
    assert direct.read_bytes() == (fixtures / "final.bcs").read_bytes()

    roles = ["coordinator", "miner", "validator"]
    keys = {r: tmp / f"{r}.key" for r in [*roles, "client"]}
    public = {r: run(binary, "keygen", key).stdout.strip() for r, key in keys.items()}
    cfg = {"anchor": read(anchor), "workers": 2, "client_key": public["client"]}
    for role, port in zip(roles, distinct_ports(len(roles)), strict=True):
        cfg[role] = {"address": f"127.0.0.1:{port}", "public_key": public[role]}
    config = tmp / "network.json"
    config.write_text(json.dumps(cfg))
    http_db = tmp / "http.sqlite"
    run(admin, "init", http_db, anchor, parent)
    with contextlib.ExitStack() as stack:
        for role in roles:
            stack.enter_context(service(binary, role, config, keys[role],
                                        http_db if role == "coordinator" else None))
        for n in range(len(steps)):
            out = run(binary, "submit", config, keys["client"], f"step-{n}",
                      fixtures / f"head-{n}.json", fixtures / f"batch-{n}.bcs")
            check(json.loads(out.stdout), fixtures, n)
    final = tmp / "http.bcs"
    run(admin, "snapshot", http_db, anchor, final)
    assert final.read_bytes() == (fixtures / "final.bcs").read_bytes()
    print(f"PASS: {len(steps)} signed CLMM publication/setup/swap steps through ledger and HTTP")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("fixtures", type=Path)
    parser.add_argument("--require-upgrade", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ranvier-defi-acceptance-") as directory:
        exercise(args.binary.resolve(), args.fixtures.resolve(), Path(directory), args.require_upgrade)


if __name__ == "__main__":
    main()
