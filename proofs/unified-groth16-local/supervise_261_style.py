# SPDX-License-Identifier: AGPL-3.0-or-later
"""Private, sampled process-tree supervisor for an explicitly authorized run."""
import ctypes
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

ELF_SHA = "43989f4c072149ee9bc26b06c301f1a838f39a3ac7555161b63f05e6163eb43c"
BINARY_SHA = "54d3e53350342fa10a74ac4000fdc08030a7f9cb074956511f20a365e444755a"
VKEY = "0x0049217850c384bce9fde89786b6f1aec356118f5c641f3a05b7191cb89f4f17"
CIRCUIT_VK_SHA = "4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696"
LIMIT = 50 * 1024**3


def require(condition, message):
    if not condition:
        raise ValueError(message)


def new_file(path, mode=0o600):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode), "wb")


def snapshot(pin, target, executable=False):
    size = pin["size"]
    require(type(size) is int and size >= 0, "invalid input size")
    require(isinstance(pin["sha256"], str) and len(pin["sha256"]) == 64, "invalid digest")
    source = Path(pin["path"])
    require(source.is_absolute(), "input path must be absolute")
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    digest = hashlib.sha256()
    with os.fdopen(fd, "rb") as source_file, new_file(target) as out:
        info = os.fstat(source_file.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size == size, "input type or size mismatch")
        remaining = size
        while remaining:
            chunk = source_file.read(min(1024 * 1024, remaining))
            require(bool(chunk), "input shortened")
            out.write(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
        require(not source_file.read(1), "input grew")
        require(digest.hexdigest() == pin["sha256"], "input hash mismatch")
    os.chmod(target, 0o500 if executable else 0o400)


def proof_env(root):
    env = {"HOME": os.environ["HOME"], "PATH": "/usr/bin:/bin", "TMPDIR": str(root / "tmp"),
           "RAYON_NUM_THREADS": "4", "TOKIO_WORKER_THREADS": "4", "GOMAXPROCS": "4",
           "RUST_LOG": "warn,sp1_prover::worker::node::full::init=debug,sp1_prover::worker::prover::recursion=info",
           "GOPROXY": "off", "GOSUMDB": "off"}
    for key in ("CORE", "SPLICING", "PREPARE_REDUCE", "RECURSION_EXECUTOR", "RECURSION_PROVER", "SETUP", "DEFERRED"):
        env["SP1_WORKER_NUM_" + key + "_WORKERS"] = "1"
        env["SP1_WORKER_" + key + "_BUFFER_SIZE"] = "1"
    env.update({"SP1_WORKER_NUMBER_OF_GAS_EXECUTORS": "1", "SP1_WORKER_GAS_EXECUTOR_BUFFER_SIZE": "1",
                "SP1_WORKER_GLOBAL_MEMORY_BUFFER_SIZE": "2", "SP1_WORKER_NUMBER_OF_SEND_SPLICE_WORKERS_PER_SPLICE": "1", "SP1_WORKER_SEND_SPLICE_INPUT_BUFFER_SIZE_PER_SPLICE": "1"})
    return env


def proof_command(root):
    return ["/usr/bin/caffeinate", "-i", "/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)",
            str(root / "binary"), str(root / "elf"), str(root / "expected"), str(root / "proof"),
            str(root / "witness"), str(root / "envelope"), str(root / "context")]


def process_rows():
    rows = []
    output = subprocess.check_output(["/bin/ps", "-axo", "pid=,ppid=,rss="], text=True)
    for line in output.splitlines():
        fields = line.split()
        require(len(fields) == 3, "unexpected ps output")
        rows.append(tuple(map(int, fields)))
    return rows


def process_tree(rows, root):
    ids = {root}
    while True:
        found = ids | {pid for pid, ppid, _ in rows if ppid in ids}
        if found == ids:
            return ids
        ids = found


def kill_tree(root, ids):
    for pid in ids:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        os.killpg(root, signal.SIGKILL)
    except ProcessLookupError:
        pass


def main():
    require(len(sys.argv) == 3, "usage: supervise.py REVIEWED_CONFIG NEW_ATTEMPT_DIRECTORY")
    cfg = json.loads(Path(sys.argv[1]).read_text())
    require(cfg["memory_limit"] == LIMIT, "expected 50 GiB tree cap")
    pins = cfg["pins"]
    require(set(pins) == {"binary", "elf", "expected", "witness", "envelope", "context"}, "incorrect pin set")
    require(pins["elf"]["sha256"] == ELF_SHA, "wrong frozen ELF")
    require(pins["binary"]["sha256"] == BINARY_SHA and cfg["vkey"] == VKEY, "wrong host or vkey pin")
    require(type(pins["expected"]["size"]) is int and pins["expected"]["size"] == 873, "wrong public size")
    require(type(pins["witness"]["size"]) is int and 0 < pins["witness"]["size"] <= 8 * 1024 * 1024, "wrong witness size")
    require(type(pins["envelope"]["size"]) is int and 0 < pins["envelope"]["size"] <= 4 * 1024 * 1024, "wrong envelope size")
    require(type(pins["context"]["size"]) is int and 0 < pins["context"]["size"] <= 4096, "wrong context size")
    circuit_dir = Path(os.environ["HOME"]) / ".sp1/circuits/groth16/v6.1.0"
    circuits = cfg["circuits"]
    require(set(circuits) == {".complete", "groth16_vk.bin", "groth16_circuit.bin", "groth16_pk.bin"}, "incomplete circuit pins")
    require(circuits["groth16_vk.bin"]["sha256"] == CIRCUIT_VK_SHA, "wrong SDK circuit verifier key")
    require(circuits[".complete"]["size"] == 0, "invalid circuit marker")
    root = Path(sys.argv[2])
    require(root.is_absolute(), "attempt directory must be absolute")
    parent = root.parent
    require(parent.resolve() == parent, "attempt parent must not contain symlinks")
    info = parent.stat()
    require(info.st_uid == os.getuid() and stat.S_ISDIR(info.st_mode) and info.st_mode & 0o077 == 0, "attempt parent must be owner-only")
    root.mkdir(mode=0o700)
    os.chmod(root, 0o700)
    (root / "tmp").mkdir(mode=0o700)
    for name in ("binary", "elf", "expected", "witness", "envelope", "context"):
        snapshot(pins[name], root / name, executable=name == "binary")
    for name, pin in circuits.items():
        fd = os.open(circuit_dir / name, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_size == pin["size"], "circuit file size mismatch")
            h = hashlib.sha256()
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
            require(h.hexdigest() == pin["sha256"], "circuit hash mismatch")
    env = proof_env(root)
    output = root / "proof"
    cmd = proof_command(root)
    lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    lib.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    lib.proc_pid_rusage.restype = ctypes.c_int
    signals = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}
    def interrupted(signum, _frame):
        raise RuntimeError(f"interrupted by signal {signum}")
    for sig in signals:
        signal.signal(sig, interrupted)
    p = None
    reason = None
    peaks = {"rss": 0, "footprint": 0}
    samples = 0
    ids = set()
    start = time.monotonic()
    with new_file(root / "pipeline.log") as log, new_file(root / "telemetry.jsonl") as telemetry:
        try:
            signal.pthread_sigmask(signal.SIG_BLOCK, signals)
            try:
                p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=env, start_new_session=True,
                                     preexec_fn=lambda: signal.pthread_sigmask(signal.SIG_UNBLOCK, signals))
            finally:
                signal.pthread_sigmask(signal.SIG_UNBLOCK, signals)
            print(f"supervisor started PID {p.pid}", flush=True)
            while p.poll() is None:
                rows = process_rows()
                ids = process_tree(rows, p.pid)
                rss = sum(rss for pid, _, rss in rows if pid in ids) * 1024
                footprint = 0
                for pid in ids:
                    ru = (ctypes.c_uint64 * 20)()
                    if lib.proc_pid_rusage(pid, 2, ctypes.byref(ru)) != 0:
                        try:
                            os.kill(pid, 0)
                        except ProcessLookupError:
                            continue
                        raise RuntimeError(f"cannot read live PID {pid} footprint")
                    footprint += ru[9]
                peaks["rss"] = max(peaks["rss"], rss)
                peaks["footprint"] = max(peaks["footprint"], footprint)
                samples += 1
                if max(rss, footprint) > LIMIT:
                    kill_tree(p.pid, ids)
                    raise RuntimeError("memory limit")
                telemetry.write((json.dumps({"unix_s": time.time(), "elapsed_s": time.monotonic()-start, "rss": rss, "footprint": footprint, "pids": sorted(ids)}) + "\n").encode())
                telemetry.flush()
                time.sleep(1)
        except BaseException as error:
            reason = repr(error)
        finally:
            for sig in signals:
                signal.signal(sig, signal.SIG_IGN)
            if p is not None:
                kill_tree(p.pid, ids)
                p.wait()
    success = p is not None and p.returncode == 0 and reason is None and output.is_file() and (root / "proof.solidity").is_file()
    result = {"pid": p.pid if p else None, "exit": p.returncode if p else None, "reason": reason,
              "samples": samples, "peak_tree_bytes": peaks, "elapsed_s": time.monotonic()-start, "success": success}
    with new_file(root / "receipt.json") as receipt:
        receipt.write((json.dumps(result, indent=2) + "\n").encode())
    print("proof attempt succeeded" if success else "proof attempt failed; see private receipt", flush=True)
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
