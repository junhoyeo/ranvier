#!/usr/bin/env python3
"""Fail-closed, sampled supervisor for the fixed no-public diagnostic only."""
import ctypes
import json
import os
import shutil
import signal
import sys
import time
from pathlib import Path

root = Path(__file__).resolve().parent
runner = Path("/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/framework-split/proofs/execute-host/target/debug/ranvier-guest-execute").resolve()
elf = Path("/Users/junhoyeo/ranvier-worktrees/alpha-qualification-5ze850zl/guest/rv64/target/riscv64im-succinct-zkvm-elf/release/ranvier-chain83-delayed-audit")
base = Path("/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3")
output = root / "audit-launch-must-not-exist.public"
log = root / "audit-launch-interpreter.log"
receipt = root / "audit-launch-receipt.json"
inputs = [base / "combined-alpha-output-1/payment-parent.bcs", base / "chain83-alpha-envelope-binding/fixtures/chain83-local-envelope/payment-envelope.bcs", base / "combined-alpha-output-1/payment-outputs.bcs", base / "combined-alpha-output-1/parent.bcs"]
if output.exists() or log.exists() or receipt.exists():
    raise SystemExit("refusing to overwrite a previous result")
if shutil.disk_usage(root).free <= 11 * 2**30:
    raise SystemExit("insufficient free disk before launch")
import hashlib
expected_hashes = [
    "f9ebcb3492b9e243608afaaea8c1eae73c6daeb0e3e6d507a97578cc72e9e635",
    "96752057603d423acf70d6f60e85f32e56635fda6ad4be6335d0a1a64cbee32f",
    "b3d981572b2e2562c476b7dc3cfb195663c514f4d92a11c3fbe1bc590f84795b",
    "e705e7ad208274555b200d4ef26c905e859dcd4110f43719fdc74fbd01247791",
    "df1e3e884a7bd9980f283ba183892cc11a25f7ca3c7682ebe81df2c7dd2123d9",
    "f0b150db31576fcc08fed5a5a6bc0aef14592d968c648c285292fe23a786e2bf",
]
for item, expected in zip([runner, elf, *inputs], expected_hashes, strict=True):
    if not item.is_file():
        raise SystemExit(f"missing input {item}")
    if hashlib.sha256(item.read_bytes()).hexdigest() != expected:
        raise SystemExit(f"input hash mismatch: {item}")

lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
lib.proc_pidpath.restype = ctypes.c_int
lib.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
lib.proc_pid_rusage.restype = ctypes.c_int
fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
actions = [(os.POSIX_SPAWN_DUP2, fd, 1), (os.POSIX_SPAWN_DUP2, fd, 2), (os.POSIX_SPAWN_CLOSE, fd)]
argv = ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)", str(runner), str(elf), str(output), *map(str, inputs)]
pid = os.posix_spawn(argv[0], argv, os.environ.copy(), file_actions=actions)
os.close(fd)
start = time.monotonic()
peak_rss = peak_footprint = samples = 0
attached = False
reason = None
status = None

def terminate():
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        return os.waitpid(pid, 0)[1]
    except ChildProcessError:
        return None

try:
    while True:
        now = time.monotonic()
        if now - start >= 180:
            reason = "wall limit reached"
            status = terminate()
            break
        if shutil.disk_usage(root).free <= 10.5 * 2**30:
            reason = "free disk threshold reached"
            status = terminate()
            break
        waited, value = os.waitpid(pid, os.WNOHANG)
        if waited:
            status = value
            if not attached or samples < 2:
                reason = "child exited before monitor attached"
            break
        namebuf = ctypes.create_string_buffer(4096)
        n = lib.proc_pidpath(pid, namebuf, len(namebuf))
        if n <= 0:
            reason = f"proc_pidpath failed: errno={ctypes.get_errno()}"
            status = terminate()
            break
        path = Path(os.fsdecode(namebuf.value)).resolve()
        if path != runner:
            if not attached and path == Path("/usr/bin/sandbox-exec").resolve() and now - start < 5:
                time.sleep(.05)
                continue
            reason = f"unexpected interpreter executable: {path}"
            status = terminate()
            break
        attached = True
        data = (ctypes.c_uint64 * 20)()
        if lib.proc_pid_rusage(pid, 2, ctypes.byref(data)) != 0:
            reason = f"proc_pid_rusage failed: errno={ctypes.get_errno()}"
            status = terminate()
            break
        rss, footprint = data[8], data[9]
        samples += 1
        peak_rss, peak_footprint = max(peak_rss, rss), max(peak_footprint, footprint)
        if max(rss, footprint) >= 4 * 2**30:
            reason = "sampled memory threshold reached"
            status = terminate()
            break
        time.sleep(.15)
except BaseException as error:
    reason = f"monitor exception: {type(error).__name__}: {error}"
    status = terminate()

elapsed = time.monotonic() - start
exit_code = os.waitstatus_to_exitcode(status) if status is not None else None
text = log.read_text(errors="replace")
marker = "DIAGNOSTIC ONLY chain83 full outputs, poststate and illustrative Alpha digest matched" in text
expected_stop = "NO-PUBLIC-OUTPUT single-start diagnostic must never succeed" in text
import re
m = re.search(r"SP1 execution: exit=(\d+), global_clk=(\d+), elapsed_ms=(\d+), public_bytes=(\d+)", text)
metrics = dict(zip(("guest_exit", "clocks", "elapsed_ms", "public_bytes"), map(int, m.groups()))) if m else None
success = reason is None and attached and samples >= 2 and exit_code == 1 and marker and expected_stop and metrics is not None and metrics["guest_exit"] == 1 and metrics["public_bytes"] == 0 and not output.exists()
result = {"diagnostic_comparison_passed": success, "proof_eligible": False, "pid": pid, "runner": str(runner), "monitor_attached": attached, "sample_count": samples, "peak_sampled_rss_bytes": peak_rss, "peak_sampled_footprint_bytes": peak_footprint, "elapsed_seconds": elapsed, "interpreter_exit": exit_code, "guest_metrics": metrics, "comparison_marker": marker, "public_file_exists": output.exists(), "failure_reason": reason}
with receipt.open("x") as f:
    json.dump(result, f, indent=2)
    f.write("\n")
print(json.dumps(result, indent=2))
sys.exit(0 if success else 1)
