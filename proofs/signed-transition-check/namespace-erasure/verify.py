"""Check terminal markers, not merely a panic exit. This ELF is non-authorizing."""

import argparse
import ctypes
import errno
import hashlib
import os
import shutil
import time
import json
from pathlib import Path
import re
import subprocess


def sha(path):
    return hashlib.sha3_256(path.read_bytes()).hexdigest()


def exited_during_sample(proc, attached, error):
    # libproc can report ESRCH just before waitpid reports the same child's exit.
    if proc.poll() is not None:
        return True
    if attached and error == errno.ESRCH:
        try:
            proc.wait(timeout=0.15)
            return True
        except subprocess.TimeoutExpired:
            pass
    return False


def run_monitored(runner, elf, public, inputs, log):
    # macOS rusage_info_v2, monitoring the actual interpreter through sandbox-exec.
    runner = runner.resolve()
    lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    lib.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    start = time.monotonic()
    rss_peak = physical_peak = samples = 0
    if shutil.disk_usage(log.parent).free <= 11 * 2**30:
        raise RuntimeError("insufficient free disk before launch")
    with log.open("xb") as file:
        proc = subprocess.Popen(
            [
                "/usr/bin/sandbox-exec",
                "-p",
                "(version 1)(allow default)(deny network*)",
                runner,
                elf,
                public,
                *inputs,
            ],
            stdout=file,
            stderr=subprocess.STDOUT,
        )
        try:
            while proc.poll() is None:
                elapsed = time.monotonic() - start
                if elapsed >= 180 or shutil.disk_usage(log.parent).free <= 10.5 * 2**30:
                    raise RuntimeError("time or free disk guard reached")
                name = ctypes.create_string_buffer(4096)
                ctypes.set_errno(0)
                if lib.proc_pidpath(proc.pid, name, len(name)) <= 0:
                    if exited_during_sample(proc, samples > 0, ctypes.get_errno()):
                        break
                    raise OSError("could not identify interpreter")
                path = Path(os.fsdecode(name.value)).resolve()
                if (
                    not samples
                    and elapsed < 3
                    and path == Path("/usr/bin/sandbox-exec").resolve()
                ):
                    time.sleep(0.02)
                    continue
                if path != runner:
                    raise RuntimeError(f"unexpected executable: {path}")
                info = (ctypes.c_uint64 * 20)()
                ctypes.set_errno(0)
                if lib.proc_pid_rusage(proc.pid, 2, ctypes.byref(info)) != 0:
                    if exited_during_sample(proc, samples > 0, ctypes.get_errno()):
                        break
                    raise OSError("could not sample interpreter")
                samples += 1
                rss_peak = max(rss_peak, info[8])
                physical_peak = max(physical_peak, info[9])
                if max(rss_peak, physical_peak) >= 4 * 2**30:
                    raise RuntimeError("sampled memory guard reached")
                time.sleep(0.1)
            if not samples:
                raise RuntimeError("interpreter exited before monitor attached")
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
    return (
        proc.returncode,
        log.read_bytes(),
        {
            "samples": samples,
            "peak_sampled_rss_bytes": rss_peak,
            "peak_sampled_footprint_bytes": physical_peak,
        },
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("runner", "elf", "fixtures", "new_results"):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    out = args.new_results
    out.mkdir()
    fixtures = args.fixtures

    def inputs(label):
        return [
            fixtures / label / name
            for name in (
                "parent.bcs",
                "transactions.bcs",
                "outputs.bcs",
                "poststate.bcs",
            )
        ]

    payment = inputs("payment-artifacts")
    withdrawal = inputs("control-artifacts")
    old = inputs("chain83-payment")
    # The independent native corpus packs all signed records into Vec. For the one-
    # withdrawal window the guest pins the transaction itself (not its Vec wrapper).
    v = withdrawal[1].read_bytes()
    if not v.startswith(b"\x01"):
        raise ValueError("expected one signed withdrawal")
    tx = out / "withdrawal.bcs"
    tx.write_bytes(v[1:])
    withdrawal[1] = tx
    if (
        sha(payment[0])
        != "4b756a0f717425fc3c8b1b0ac52f4cf6d6a10830f06da4a73bea462d24ff9c4f"
        or sha(withdrawal[0])
        != "83b1a52c3685f434b6a3096c3cf8b40f6eba291e9a51979b9050b7526ed740e1"
    ):
        raise ValueError("wrong fixture parent")
    accepted = b"namespace-free diagnostic matched chain184 full outputs and poststate:"
    end = b"diagnostic complete; no payment proof public values"
    # A successful *comparison* must still abort and cannot produce proof public values.
    for name, files, rejection in [
        ("alpha-success-abort", payment, None),
        ("withdrawal", withdrawal, None),
        ("feature-enabled", old, b"feature 36 is enabled"),
        (
            "wrong-oracle",
            [payment[0], payment[1], withdrawal[2], payment[3]],
            b"complete signed output mismatch",
        ),
        (
            "wrong-poststate",
            [withdrawal[0], withdrawal[1], withdrawal[2], withdrawal[0]],
            b"complete signed poststate mismatch",
        ),
    ]:
        public = out / (name + ".public")
        log = out / (name + ".log")
        code, stderr, memory = run_monitored(args.runner, args.elf, public, files, log)
        m = re.search(
            rb"SP1 execution: exit=1, global_clk=(\d+), elapsed_ms=\d+, public_bytes=0",
            stderr,
        )
        if code != 1 or public.exists() or not m:
            raise ValueError(f"{name}: not the expected termination")
        if rejection is None:
            if accepted not in stderr or end not in stderr:
                raise ValueError(f"{name}: incomplete comparison")
        elif rejection not in stderr or accepted in stderr:
            raise ValueError(f"{name}: wrong rejection")
        print(
            json.dumps(
                {
                    "control": name,
                    **memory,
                    "clocks": int(m[1]),
                    "comparison_matched": rejection is None,
                    "public_bytes": 0,
                }
            ),
            flush=True,
        )


if __name__ == "__main__":
    main()
