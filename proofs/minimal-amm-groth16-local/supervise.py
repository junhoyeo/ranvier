# SPDX-License-Identifier: AGPL-3.0-or-later
import ctypes, hashlib, json, os, signal, subprocess, sys, time
from pathlib import Path
cfg = json.loads(Path(sys.argv[1]).read_text())
assert cfg["memory_limit"] == 50 * 2**30, "expected 50 GiB tree cap"
assert Path(cfg["output"]).is_absolute(), "output must be absolute"
root = Path(sys.argv[1]).parent
assert set(cfg["pins"]) == {"binary", "elf", "expected", "witness", "signed"}
assert cfg["pins"]["elf"]["sha256"] == "faf62b1fa22b897f2a2e5453064d0f1bb51d60b4deee622d92dbfd15cf70c837"
assert cfg["pins"]["expected"]["size"] == 88230
assert cfg["pins"]["signed"]["size"] == 9359
assert 0 < cfg["pins"]["witness"]["size"] <= 8 * 1024 * 1024
for name, pin in cfg["pins"].items():
    path = Path(pin["path"])
    assert path.is_absolute() and path.is_file(), name
    assert path.stat().st_size == pin["size"], name
    assert hashlib.sha256(path.read_bytes()).hexdigest() == pin["sha256"], name
for name in ("pipeline.log", "telemetry.jsonl", "receipt.json"):
    assert not (root / name).exists(), name
assert not Path(cfg["output"]).exists() and not Path(cfg["output"] + ".solidity").exists(), "refuse overwrite"
lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
lib.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
lib.proc_pid_rusage.restype = ctypes.c_int
env = {"HOME": os.environ["HOME"], "PATH": "/usr/bin:/bin", "TMPDIR": "/tmp", "RAYON_NUM_THREADS": "4", "TOKIO_WORKER_THREADS": "4", "GOMAXPROCS": "4", "RUST_LOG": "warn,sp1_prover::worker::node::full::init=debug,sp1_prover::worker::prover::recursion=info", "GOPROXY": "off", "GOSUMDB": "off", "SP1_WORKER_NUM_CORE_WORKERS": "1", "SP1_WORKER_CORE_BUFFER_SIZE": "1", "SP1_WORKER_NUM_SPLICING_WORKERS": "1", "SP1_WORKER_SPLICING_BUFFER_SIZE": "1", "SP1_WORKER_NUMBER_OF_SEND_SPLICE_WORKERS_PER_SPLICE": "1", "SP1_WORKER_SEND_SPLICE_INPUT_BUFFER_SIZE_PER_SPLICE": "1", "SP1_WORKER_NUM_PREPARE_REDUCE_WORKERS": "1", "SP1_WORKER_PREPARE_REDUCE_BUFFER_SIZE": "1", "SP1_WORKER_NUM_RECURSION_EXECUTOR_WORKERS": "1", "SP1_WORKER_RECURSION_EXECUTOR_BUFFER_SIZE": "1", "SP1_WORKER_NUM_RECURSION_PROVER_WORKERS": "1", "SP1_WORKER_RECURSION_PROVER_BUFFER_SIZE": "1"}
cmd = ["/usr/bin/caffeinate", "-i", "/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)", cfg["pins"]["binary"]["path"], cfg["pins"]["elf"]["path"], cfg["pins"]["expected"]["path"], cfg["output"], cfg["pins"]["witness"]["path"], cfg["pins"]["signed"]["path"]]
with (root / "pipeline.log").open("x") as log, (root / "telemetry.jsonl").open("x") as telemetry:
    p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=env, start_new_session=True)
    start = time.monotonic(); peaks = {"rss": 0, "footprint": 0}; samples = 0; reason = None
    print("PID", p.pid, flush=True)
    try:
        while p.poll() is None:
            rows = [list(map(int, line.split())) for line in subprocess.check_output(["/bin/ps", "-axo", "pid=,ppid=,rss="], text=True).splitlines() if len(line.split()) == 3]
            ids = {p.pid}; prev = set()
            while ids != prev:
                prev = ids.copy(); ids.update(pid for pid, ppid, _ in rows if ppid in ids)
            rss = sum(rss for pid, _, rss in rows if pid in ids) * 1024; footprint = 0
            for pid in ids:
                ru = (ctypes.c_uint64 * 20)()
                if lib.proc_pid_rusage(pid, 2, ctypes.byref(ru)) != 0:
                    raise RuntimeError(f"cannot read footprint for {pid}")
                footprint += ru[9]
            peaks["rss"] = max(peaks["rss"], rss); peaks["footprint"] = max(peaks["footprint"], footprint); samples += 1
            telemetry.write(json.dumps({"unix_s": time.time(), "elapsed_s": time.monotonic()-start, "rss": rss, "footprint": footprint, "pids": sorted(ids)}) + "\n"); telemetry.flush()
            if max(rss, footprint) > cfg["memory_limit"]:
                reason = "memory limit"; os.killpg(p.pid, signal.SIGKILL); break
            time.sleep(.5)
        p.wait()
    except BaseException as error:
        reason = "monitor failure: " + repr(error)
        try: os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError: pass
        p.wait()
    result = {"pid": p.pid, "exit": p.returncode, "reason": reason, "samples": samples, "peak_tree_bytes": peaks, "elapsed_s": time.monotonic()-start, "output_exists": Path(cfg["output"]).exists(), "config": cfg}
    (root / "receipt.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)
    sys.exit(0 if p.returncode == 0 and not reason and Path(cfg["output"]).is_file() else 1)
