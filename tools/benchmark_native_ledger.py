#!/usr/bin/env python3
"""Compare local serial SQLite commits to independent signed native HTTP roles on the same A/B inputs."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import platform
import selectors
import sqlite3
from statistics import median
import tempfile
from time import perf_counter_ns

from native_http_acceptance import distinct_ports, read, run, service


def us(start):
    return (perf_counter_ns() - start) // 1000


def invoke(*args):
    t = perf_counter_ns()
    p = run(*args)
    wall = us(t)
    return json.loads(p.stdout), wall


def require(ok, message):
    if not ok:
        raise ValueError(message)


def timings(proc, seq):
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stderr, selectors.EVENT_READ)
        if not selector.select(5):
            raise ValueError("native coordinator did not emit --timings record")
    record = json.loads(proc.stderr.readline())
    require(record.pop("kind") == "native_commit_timings" and record["sequence"] == seq,
            "wrong coordinator timing record")
    return record


def network(http, fixtures, tmp, workers):
    roles = ["coordinator", "miner", "validator"]
    keys = {r: tmp / (r + ".key") for r in [*roles, "client"]}
    public = {r: run(http, "keygen", key).stdout.strip() for r, key in keys.items()}
    config = {"anchor": read(fixtures / "anchor.json"), "workers": workers, "client_key": public["client"]}
    for role, port in zip(roles, distinct_ports(len(roles)), strict=True):
        config[role] = {"address": f"127.0.0.1:{port}", "public_key": public[role]}
    path = tmp / "network.json"
    path.write_text(json.dumps(config))
    return keys, path


def measure(kind, http, ledger, fixtures, tmp, workers, labels):
    db = tmp / "ledger.sqlite3"
    anchor = fixtures / "anchor.json"
    genesis = fixtures / "genesis-head.json"
    initial, init_us = invoke(ledger, "init", db, anchor, fixtures / "parent.bcs")
    require(initial == read(genesis), "genesis differs")
    result = {"init_wall_us": init_us, "windows": {}}
    receipts = {}
    keys, cfg = network(http, fixtures, tmp, workers) if kind == "http" else ({}, None)

    def submit(label, parent):
        batch = fixtures / (label + ".bcs")
        if kind == "http":
            receipt, elapsed = invoke(http, "submit", cfg, keys["client"], label, parent, batch)
            return receipt, {"client_wall_us": elapsed}
        data, elapsed = invoke(ledger, "submit", db, anchor, parent, label, batch, "sequential_only", "1")
        receipt = data.pop("receipt")
        return receipt, {"client_wall_us": elapsed, **data}

    with ExitStack() as processes:
        if kind == "http":
            start = perf_counter_ns()
            for peer in ("miner", "validator"):
                processes.enter_context(service(http, peer, cfg, keys[peer]))
            coordinator = processes.enter_context(service(http, "coordinator", cfg, keys["coordinator"], db, timings=True))
            result["three_roles_startup_wall_us"] = us(start)
        parent = genesis
        for label in labels:
            receipt, observation = submit(label, parent)
            expected_output = (fixtures / (label + ".out.bcs")).read_bytes()
            require(receipt["key"] == label and receipt["parent"] == read(parent), "wrong fixed parent/key")
            require(receipt["head"] == read(fixtures / (label + "-head.json")), "wrong committed head")
            require(bytes(receipt["outputs_bcs"]) == expected_output, "different native VM output bytes")
            require(receipt["outputs_digest"] == hashlib.sha3_256(expected_output).hexdigest(), "wrong output digest")
            require(receipt["batch_digest"] == hashlib.sha3_256((fixtures / (label + ".bcs")).read_bytes()).hexdigest(),
                    "wrong signed batch digest")
            if kind == "http":
                observation.update(timings(coordinator, receipt["head"]["sequence"]))
            result["windows"][label] = observation
            receipts[label] = receipt
            parent = fixtures / (label + "-head.json")
    # No miner or validator runs during HTTP history lookup. Serial admin invocations always reopen the DB.
    with ExitStack() as restart:
        if kind == "http":
            start = perf_counter_ns()
            restart.enter_context(service(http, "coordinator", cfg, keys["coordinator"], db))
            result["coordinator_restart_wall_us"] = us(start)
        retry, result["historical_retry"] = submit(labels[0], genesis)
        require(retry == receipts[labels[0]], "restart did not return the exact historical receipt")
    final_image = tmp / "post.bcs"
    final_head, result["snapshot_export_wall_us"] = invoke(ledger, "snapshot", db, anchor, final_image)
    require(final_head == receipts[labels[-1]]["head"], "historical retry changed head")
    require(final_image.read_bytes() == (fixtures / "final.bcs").read_bytes(), "different persisted full snapshot")
    with sqlite3.connect(f"{db.as_uri()}?mode=ro", uri=True) as connection:
        require(connection.execute("PRAGMA journal_mode").fetchone() == ("wal",), "expected SQLite WAL")
        windows = dict(connection.execute("SELECT request_key,length(receipt) FROM windows"))
        require(set(windows) == set(labels), "unexpected persisted windows after restart")
    return result, windows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--variant", nargs=2, metavar=("NAME", "BIN_DIR"), action="append", required=True,
                        help="release pair to run; repeat to rotate variants in the same experiment")
    parser.add_argument("--windows", nargs="+", default=["a", "b"], help="ordered fixture window names")
    parser.add_argument("--fixtures", required=True, type=Path)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--rounds", type=int, default=6)
    args = parser.parse_args()
    require(args.rounds >= 2 and args.workers >= 2, "need >=2 rounds and >=2 workers")
    fixtures = args.fixtures.resolve()
    variants = [(name, Path(path)) for name, path in args.variant]
    require(len(set(name for name, _ in variants)) == len(variants), "duplicate variant names")
    labels = args.windows
    require(len(set(labels)) == len(labels) and all(label.isalnum() for label in labels), "invalid window names")
    sample_files = ["anchor.json", "parent.bcs", "final.bcs"] + [label + ext for label in labels for ext in (".bcs", ".out.bcs")]
    report = {"platform": platform.platform(), "logical_cpus": os.cpu_count(), "workers": args.workers,
              "fixtures": {n: {"bytes": (fixtures/n).stat().st_size, "sha256": hashlib.sha256((fixtures/n).read_bytes()).hexdigest()}
                           for n in sample_files}, "variants": {}}
    for name, directory in variants:
        binaries = [directory / b for b in ("ranvier-native-http", "ranvier-native-ledger")]
        report["variants"][name] = {"binary_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                                     for p in binaries}, "samples": []}
    for i in range(args.rounds):
        offset = i % len(variants)
        for name, directory in variants[offset:] + variants[:offset]:
            http, ledger = (directory.resolve() / b for b in ("ranvier-native-http", "ranvier-native-ledger"))
            row = {}
            for kind in (("serial", "http") if i % 2 == 0 else ("http", "serial")):
                with tempfile.TemporaryDirectory(prefix="ranvier-ledger-perf-") as tmp:
                    row[kind], sizes = measure(kind, http, ledger, fixtures, Path(tmp), args.workers, labels)
                    require(sizes == report.setdefault("persisted_receipt_bytes", sizes), "receipt size changed")
            report["variants"][name]["samples"].append(row)
    for data in report["variants"].values():
        data["median_client_wall_us"] = {kind: {label: median(row[kind]["windows"][label]["client_wall_us"]
            for row in data["samples"]) for label in labels} for kind in ("serial", "http")}
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
