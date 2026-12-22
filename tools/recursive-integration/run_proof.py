#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run a local proof stage with bounded resources and retained input identities."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def process_tree(root_pid):
    rows = [tuple(map(int, line.split())) for line in subprocess.check_output(
        ["ps", "-axo", "pid=,ppid=,rss="], text=True,
    ).splitlines() if len(line.split()) == 3]
    ids = {root_pid}
    while True:
        larger = ids | {pid for pid, parent, _ in rows if parent in ids}
        if larger == ids:
            break
        ids = larger
    return ids, sum(rss * 1024 for pid, _, rss in rows if pid in ids)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attempt", type=Path, required=True)
    parser.add_argument("--input", type=Path, action="append", default=[])
    parser.add_argument("--memory-gib", type=int, default=56)
    parser.add_argument("--disk-floor-gib", type=int, default=8)
    parser.add_argument("--wall-seconds", type=int, default=14400)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command or min(args.memory_gib, args.disk_floor_gib, args.wall_seconds) <= 0:
        parser.error("expected positive limits and a command following --")
    executable = Path(shutil.which(command[0]) or command[0]).resolve(strict=True)
    command[0] = str(executable)
    paths = [executable, *(path.resolve(strict=True) for path in args.input)]
    pins = {str(path): {"bytes": path.stat().st_size, "sha256": sha256(path)} for path in paths}
    args.attempt.mkdir(parents=True, exist_ok=False)
    env = {name: os.environ[name] for name in ("HOME", "PATH", "TMPDIR") if name in os.environ}
    # Memory follows the single worker slots below, so extra threads only shorten each stage.
    env.update(RAYON_NUM_THREADS=os.environ.get("RANVIER_PROVER_THREADS", "4"),
               TOKIO_WORKER_THREADS="4", GOMAXPROCS="4",
               GOPROXY="off", GOSUMDB="off", RUST_LOG="info")
    for name in ["NUM_CORE_WORKERS", "CORE_BUFFER_SIZE", "NUM_SPLICING_WORKERS",
                 "SPLICING_BUFFER_SIZE", "NUMBER_OF_SEND_SPLICE_WORKERS_PER_SPLICE",
                 "SEND_SPLICE_INPUT_BUFFER_SIZE_PER_SPLICE", "NUM_PREPARE_REDUCE_WORKERS",
                 "PREPARE_REDUCE_BUFFER_SIZE", "NUM_RECURSION_EXECUTOR_WORKERS",
                 "RECURSION_EXECUTOR_BUFFER_SIZE", "NUM_RECURSION_PROVER_WORKERS",
                 "RECURSION_PROVER_BUFFER_SIZE"]:
        env["SP1_WORKER_" + name] = "1"
    libproc = None
    if sys.platform == "darwin":
        libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        libproc.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
        libproc.proc_pid_rusage.restype = ctypes.c_int
        command = ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)", *command]
    config = {"command": command, "inputs": pins, "memory_gib": args.memory_gib,
              "disk_floor_gib": args.disk_floor_gib, "wall_seconds": args.wall_seconds}
    (args.attempt / "config.json").write_text(json.dumps(config, indent=2) + "\n")
    peak_rss = peak_footprint = 0
    reason = None
    start = time.monotonic()
    with (args.attempt / "pipeline.log").open("x") as log, (args.attempt / "telemetry.jsonl").open("x") as telemetry:
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=env, start_new_session=True)
        print(f"proof-stage pid={process.pid}", flush=True)
        try:
            while process.poll() is None:
                ids, rss = process_tree(process.pid)
                footprint = 0
                if libproc:
                    for pid in ids:
                        usage = (ctypes.c_uint64 * 20)()
                        if libproc.proc_pid_rusage(pid, 2, ctypes.byref(usage)) == 0:
                            footprint += usage[9]
                peak_rss = max(peak_rss, rss)
                peak_footprint = max(peak_footprint, footprint)
                elapsed = time.monotonic() - start
                free = shutil.disk_usage(args.attempt).free
                telemetry.write(json.dumps({"elapsed_seconds": elapsed, "rss": rss,
                                           "footprint": footprint, "disk_free": free}) + "\n")
                telemetry.flush()
                if max(rss, footprint) > args.memory_gib * 1024**3:
                    raise RuntimeError("memory limit exceeded")
                if free < args.disk_floor_gib * 1024**3:
                    raise RuntimeError("disk floor reached")
                if elapsed > args.wall_seconds:
                    raise RuntimeError("wall time limit exceeded")
                time.sleep(1)
            process.wait()
        except BaseException as error:
            reason = str(error) or type(error).__name__
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
    result = {"exit_code": process.returncode, "reason": reason,
              "elapsed_seconds": time.monotonic() - start,
              "peak_tree_rss": peak_rss, "peak_tree_footprint": peak_footprint,
              "inputs_unchanged": all(sha256(Path(path)) == pin["sha256"] for path, pin in pins.items())}
    (args.attempt / "receipt.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)
    raise SystemExit(0 if process.returncode == 0 and reason is None and result["inputs_unchanged"] else 1)


if __name__ == "__main__":
    main()
