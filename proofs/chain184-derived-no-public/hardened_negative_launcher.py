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
elf = Path("/Users/junhoyeo/ranvier-worktrees/alpha-qualification-5ze850zl/guest/rv64/target/riscv64im-succinct-zkvm-elf/release/ranvier-chain184-derived-no-public")
base = Path("/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3")
output = root / "hardened-negative-must-not-exist.public"
log = root / "hardened-negative-interpreter.log"
receipt = root / "hardened-negative-receipt.json"
inputs = [base / "delayed-field-payment-artifacts/parent.bcs", base / "delayed-field-payment-artifacts/transactions.bcs", base / "delayed-field-payment-artifacts/outputs.bcs", base / "delayed-field-payment-artifacts/poststate.bcs", root / "native-facts-v4-mutated.bin"]
if output.exists() or log.exists() or receipt.exists():
    raise SystemExit("refusing to overwrite a previous result")
if shutil.disk_usage(root).free <= 15 * 2**30:
    raise SystemExit("insufficient free disk before launch")
import hashlib
expected_hashes = [
    "f9ebcb3492b9e243608afaaea8c1eae73c6daeb0e3e6d507a97578cc72e9e635",
    "7f9b9d52597c91aab890bcf2da0f07ec90ad27297677eab4c2b6453b4938544e",
    "bdad7e79af2941fb29ef696e525ccfb88101624c87655f3a0e7869800891fa89",
    "0a205f72cc49f074d794dab17adf5b893eac8aeca43da189f4ec1b0aa9f7fd33",
    "df1e3e884a7bd9980f283ba183892cc11a25f7ca3c7682ebe81df2c7dd2123d9",
    "fc5a0dfde9d7eff2e3fcf5de697a302bb1066501c0fc7f0ffbc5075ccafbad19",
    "fdbd633e723953d522b4c6aa93d04326818e8c9c832ba3db1a0d3f230949316e",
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
        if shutil.disk_usage(root).free <= 13 * 2**30:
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
            errno = ctypes.get_errno()
            # A natural exit between WNOHANG and libproc is not a live-child
            # monitoring failure; prove that the child is already reaped.
            if errno == 3:
                waited, value = os.waitpid(pid, os.WNOHANG)
                if waited == pid:
                    status = value
                    if not attached or samples < 2:
                        reason = "child exited before monitor attached"
                    break
            reason = f"proc_pidpath failed: errno={errno}"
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
            errno = ctypes.get_errno()
            # A natural exit between WNOHANG and libproc is not a live-child
            # monitoring failure; prove that the child is already reaped.
            if errno == 3:
                waited, value = os.waitpid(pid, os.WNOHANG)
                if waited == pid:
                    status = value
                    if not attached or samples < 2:
                        reason = "child exited before monitor attached"
                    break
            reason = f"proc_pid_rusage failed: errno={errno}"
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
marker = "independent native facts mismatch" in text
expected_stop = "independent native facts mismatch" in text
import re
m = re.search(r"SP1 execution: exit=(\d+), global_clk=(\d+), elapsed_ms=(\d+), public_bytes=(\d+)", text)
metrics = dict(zip(("guest_exit", "clocks", "elapsed_ms", "public_bytes"), map(int, m.groups()))) if m else None
success = reason is None and attached and samples >= 2 and exit_code == 1 and marker and expected_stop and metrics is not None and metrics["guest_exit"] == 1 and metrics["public_bytes"] == 0 and "DIAGNOSTIC ONLY chain184 derived fees Alpha supply holding and empty outbox matched" not in text and not output.exists()
result = {"negative_mismatch_rejected": success, "proof_eligible": False, "pid": pid, "runner": str(runner), "monitor_attached": attached, "sample_count": samples, "peak_sampled_rss_bytes": peak_rss, "peak_sampled_footprint_bytes": peak_footprint, "elapsed_seconds": elapsed, "interpreter_exit": exit_code, "guest_metrics": metrics, "comparison_marker": marker, "public_file_exists": output.exists(), "failure_reason": reason}
with receipt.open("x") as f:
    json.dump(result, f, indent=2)
    f.write("\n")
print(json.dumps(result, indent=2))
sys.exit(0 if success else 1)
