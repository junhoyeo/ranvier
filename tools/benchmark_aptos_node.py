#!/usr/bin/env python3
"""Run the native node benchmark on two equal-size signed vault workloads."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
from statistics import median
import subprocess
from time import perf_counter_ns


APTOS_PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
SEQUENTIAL = "sequential_only"
PARALLEL = "parallel_only"


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def invoke(command):
    start = perf_counter_ns()
    response = subprocess.run(command, stdout=subprocess.PIPE, check=True)
    wall_us = (perf_counter_ns() - start) // 1000
    return json.loads(response.stdout), wall_us


def summarize(data, rounds, warmup, workers, count):
    if data["backend"] != "Aptos" or data["aptos_pin"] != APTOS_PIN:
        raise ValueError("not a benchmark of the requested Aptos VM revision")
    if (data["rounds"], data["warmup"], data["workers"]) != (rounds, warmup, workers):
        raise ValueError("benchmark configuration mismatch")
    if data["statuses"] != ["success"] * count or data["transaction_count"] != count:
        raise ValueError("the benchmark requires all payments to succeed")
    if data["final_state_root"] == data["parent_state_root"]:
        raise ValueError("payments did not change the state commitment")
    samples = data["samples"]
    if len(samples) != 2 * rounds:
        raise ValueError("expected one serial and one parallel execution per measured round")
    for i in range(rounds):
        pair = samples[2*i:2*i + 2]
        expected = [SEQUENTIAL, PARALLEL] if (i + warmup) % 2 == 0 else [PARALLEL, SEQUENTIAL]
        if [r["mode"] for r in pair] != expected or any(r["round"] != i for r in pair):
            raise ValueError("expected alternating paired measurements")
    metrics = {}
    for mode, expected_workers in [(SEQUENTIAL, 1), (PARALLEL, workers)]:
        rows = [r for r in samples if r["mode"] == mode]
        if any(
            r["workers"] != expected_workers or r["transaction_count"] != count or r["execution_us"] <= 0
            for r in rows
        ):
            raise ValueError("incomplete or inconsistent sample data")
        times = [r["execution_us"] for r in rows]
        metrics[mode] = {
            "median_execution_us": median(times), "min_execution_us": min(times),
            "max_execution_us": max(times), "payments_per_vm_second": count * 1_000_000 / median(times),
        }
    metrics["sequential_over_parallel_vm_time"] = (
        metrics[SEQUENTIAL]["median_execution_us"] / metrics[PARALLEL]["median_execution_us"]
    )
    return metrics


def independent_replay(node, parent, batch, benchmark, workers):
    """Fresh node process; compare committed native outputs as well as the materialized root."""
    command = [str(node), "execute", "--backend", "aptos", "--state", str(parent), "--input", str(batch),
               "--mode", SEQUENTIAL, "--workers", str(workers)]
    samples = []
    for _ in range(benchmark["rounds"]):
        data, wall_us = invoke(command)
        for key in ("backend", "aptos_pin", "parent_version", "parent_state_root", "batch_digest",
                    "outputs_digest", "transaction_count", "statuses", "final_state_root"):
            if data[key] != benchmark[key]:
                raise ValueError(f"independent replay disagreed on {key}")
        if data["mode"] != SEQUENTIAL or data["workers"] != 1:
            raise ValueError("replay did not use the sequential VM")
        if hashlib.sha3_256(bytes.fromhex(data["outputs_bcs"])).hexdigest() != data["outputs_digest"]:
            raise ValueError("replay output bytes did not match the output commitment")
        samples.append({"execution_us": data["execution_us"], "cli_wall_us": wall_us})
    return {"argv_basenames": [Path(arg).name for arg in command], "samples": samples}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", type=Path, required=True, help="ranvier-node built with aptos-backend")
    parser.add_argument("--fixtures", type=Path, required=True, help="vault_bench_fixture output directory")
    parser.add_argument("--size", type=int, default=32, help="expected number of successful payments in each BCS file")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--rounds", type=int, default=6)
    args = parser.parse_args()
    if args.rounds < 2 or args.warmup < 0 or args.workers < 2 or args.size < 1:
        parser.error("need >=2 rounds and workers, nonnegative warmup, and a positive workload size")

    node = args.node.resolve()
    parent = args.fixtures / "parent.bcs"
    report = {
        "node_sha256": file_sha256(node), "parent_bcs_sha256": file_sha256(parent),
        "platform": platform.platform(), "logical_cpus": os.cpu_count(), "workloads": {},
    }
    for profile in ("distinct", "shared"):
        batch = args.fixtures / f"{profile}.bcs"
        command = [str(node), "benchmark", "--backend", "aptos", "--state", str(parent), "--input", str(batch),
                   "--workers", str(args.workers), "--rounds", str(args.rounds), "--warmup", str(args.warmup)]
        data, wall_us = invoke(command)
        metrics = summarize(data, args.rounds, args.warmup, args.workers, args.size)
        report["workloads"][profile] = {
            "batch_bcs_sha256": file_sha256(batch), "argv_basenames": [Path(arg).name for arg in command],
            "cli_wall_us": wall_us,
            "raw": data, "summary": metrics,
            "independent_sequential_replay": independent_replay(node, parent, batch, data, args.workers),
        }
    distinct, shared = (report["workloads"][p]["raw"] for p in ("distinct", "shared"))
    if distinct["parent_state_root"] != shared["parent_state_root"] or distinct["batch_digest"] == shared["batch_digest"]:
        raise ValueError("expected two different workloads against the same parent")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
