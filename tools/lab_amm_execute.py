#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Execute one independently pinned AMM lab fixture; no proof or finality.

Inputs/pins are supplied by an independent operator; a receipt is not an
oracle. Uses an independently pinned SP1 6.10 gas-host binary, under macOS
sandbox network denial. This is local diagnostic infrastructure only. All
output path ancestors must be stable and trusted for the entire run; processes
running as the same UID are inside the trust boundary.
"""
import argparse
import hashlib
import os
import re
import selectors
import signal
import stat
import sys
from pathlib import Path

ROOT = bytes.fromhex("19fe833bf3a51d590fc1b599a280fcc366560743f442ff1e20d25a25a5f817e9")
VERSION = 2
SIGNED_LEN = 171_820
SIGNED_SHA3 = "e92dda86ff523ba9906055712dd2eb0ac17f03486ca45a2750256e8118952997"
WITNESS_SHA3 = "ad4a9220b61838fcd41ddf7b17b23da2061180ee5e36743b219052b608d286a3"
PROFILE_SHA3 = "9b7d56106cb3bb08917168d152bff590a081619db6f0134789fa7053736da4cc"
# Existing WitnessState::MAX_WITNESS_BYTES; this is a lab input bound, not a
# qualified production consensus cap.
WITNESS_MAX = 8 * 1024 * 1024
# Local diagnostic log ceiling, not a consensus or proving-work limit.
STDERR_MAX = 8 * 1024 * 1024
DOMAIN = b"ranvier/amm-diagnostic-bundle/v1"
# Exact sizes measured from the independently identified lab build/oracle,
# not production limits. A different ELF or host needs a new reviewed profile.
ELF_SIZE = 28_519_312
ELF_SHA256 = "9ccbfc750a15230664db8c72919d0e18d3d3e12f0fd7e961f47bdc7c8195adda"
HOST_SIZE = 39_305_832
HOST_SHA256 = "5fb25308ac47e73aa9ea88007606c127189e886a46f44759096835acff37d462"
INTERPRETER_SIZE = 8_240_808
INTERPRETER_SHA256 = "f9ebcb3492b9e243608afaaea8c1eae73c6daeb0e3e6d507a97578cc72e9e635"
OBSERVATIONS_SIZE = 445
OBSERVATIONS_SHA3 = "7cc313581ade87360755dfd37eab6bc5079cc1eed23409632c81d0546d630389"
ORACLE_OUTPUT_SIZE = 849_819


def hex_pin(value):
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("pins must be 32-byte lowercase hex")
    return value


def bounded_read(path, max_size, exact_size=None, durable=False):
    # Inspect the opened file, not a separately resolved path; retain and use
    # exactly the bytes hashed here rather than reopening the source later.
    flags = os.O_RDWR if durable else os.O_RDONLY
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"not a regular file: {path}")
        size = info.st_size
        if size > max_size or (exact_size is not None and size != exact_size):
            raise ValueError(f"invalid file size: {path}")
        data = f.read(max_size + 1)
        if durable:
            os.fsync(f.fileno())
    if len(data) != size:
        raise ValueError(f"file changed or exceeded limit while reading: {path}")
    return data


def sha3(data):
    return hashlib.sha3_256(data).hexdigest()


def bcs_vec(data):
    n = len(data)
    prefix = bytearray()
    while n >= 128:
        prefix.append((n & 127) | 128)
        n >>= 7
    return bytes(prefix + bytes([n])) + data


def write_new(path, data, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def run_capped(args, out_dir, stdout_max, prefix):
    """Stream both pipes; kill and reap the child group on any failure."""
    fds = set()
    selector = None
    pid = None
    def remember(fd):
        fds.add(fd)
        return fd
    def close_fd(fd):
        if fd in fds:
            fds.remove(fd)
            os.close(fd)
    def reap(child):
        while True:
            try:
                return os.waitpid(child, 0)[1]
            except InterruptedError:
                continue
    try:
        stdout_fd = remember(os.open(out_dir / f"{prefix}.stdout.log", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        stderr_fd = remember(os.open(out_dir / f"{prefix}.stderr.log", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        out_r, out_w = os.pipe()
        remember(out_r); remember(out_w)
        err_r, err_w = os.pipe()
        remember(err_r); remember(err_w)
        actions = [(os.POSIX_SPAWN_DUP2, out_w, 1), (os.POSIX_SPAWN_DUP2, err_w, 2),
                   (os.POSIX_SPAWN_CLOSE, out_r), (os.POSIX_SPAWN_CLOSE, err_r),
                   (os.POSIX_SPAWN_CLOSE, out_w), (os.POSIX_SPAWN_CLOSE, err_w)]
        pid = os.posix_spawn(args[0], args, os.environ.copy(), file_actions=actions, setpgroup=0)
        close_fd(out_w)
        close_fd(err_w)
        selector = selectors.DefaultSelector()
        limits = {out_r: (stdout_fd, stdout_max), err_r: (stderr_fd, STDERR_MAX)}
        totals = {out_r: 0, err_r: 0}
        for fd in limits:
            os.set_blocking(fd, False)
            selector.register(fd, selectors.EVENT_READ)
        while selector.get_map():
            for key, _ in selector.select():
                fd = key.fd
                try:
                    chunk = os.read(fd, 65_536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(fd)
                    close_fd(fd)
                    continue
                dest, limit = limits[fd]
                if totals[fd] + len(chunk) > limit:
                    raise RuntimeError("stdout or stderr limit exceeded")
                totals[fd] += len(chunk)
                view = memoryview(chunk)
                while view:
                    view = view[os.write(dest, view):]
        status = reap(pid)
        pid = None
        os.fsync(stdout_fd)
        os.fsync(stderr_fd)
        if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
            raise RuntimeError("SP1 execute failed; see retained stdout/stderr logs")
    finally:
        if pid is not None:
            try:
                os.killpg(pid, signal.SIGKILL)
            except PermissionError:
                # On macOS an already-exited child can transiently report
                # EPERM for its group. Try the owned child before reaping.
                try:
                    os.kill(pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
            except ProcessLookupError:
                pass
            reap(pid)
        if selector is not None:
            selector.close()
        for fd in list(fds):
            close_fd(fd)


def file_limited_command(argv, max_file_bytes):
    """Set an exact per-child RLIMIT_FSIZE before exec, not in this parent."""
    code = ("import os,resource,sys; "
            "n=int(sys.argv[1]); resource.setrlimit(resource.RLIMIT_FSIZE,(n,n)); "
            "os.execv(sys.argv[2],sys.argv[2:])")
    return [sys.executable, "-c", code, str(max_file_bytes), *argv]


def compare_interpreter_public(path, expected):
    actual = bounded_read(path, len(expected), len(expected), durable=True)
    if actual != expected:
        raise RuntimeError("PGU host and interpreter public bytes differ")


def publish_completion(out_dir, result):
    """Atomically publish a no-replacement marker after durable artifacts."""
    pending = out_dir / ".complete.pending"
    write_new(pending, result)
    os.link(pending, out_dir / "COMPLETE")
    dir_fd = os.open(out_dir, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--elf", type=Path, required=True)
    p.add_argument("--elf-sha256", type=hex_pin, required=True)
    p.add_argument("--gas-host", type=Path, required=True)
    p.add_argument("--gas-host-sha256", type=hex_pin, required=True)
    p.add_argument("--interpreter", type=Path, required=True)
    p.add_argument("--interpreter-sha256", type=hex_pin, required=True)
    p.add_argument("--signed", type=Path, required=True)
    p.add_argument("--bundle", type=Path, required=True)
    p.add_argument("--witness-sha3", type=hex_pin, required=True)
    p.add_argument("--observations-sha3", type=hex_pin, required=True)
    p.add_argument("--observations-size", type=int, required=True,
                   help="independently pinned exact byte length")
    p.add_argument("--out", type=Path, required=True, help="new output directory")
    a = p.parse_args()
    if (a.elf_sha256 != ELF_SHA256 or a.gas_host_sha256 != HOST_SHA256
            or a.interpreter_sha256 != INTERPRETER_SHA256):
        raise ValueError("ELF or runner pin does not match this lab profile")
    if a.witness_sha3 != WITNESS_SHA3:
        raise ValueError("witness does not match the new lab bundle pin")
    if a.observations_size != OBSERVATIONS_SIZE or a.observations_sha3 != OBSERVATIONS_SHA3:
        raise ValueError("observation does not match independently reviewed lab pin")
    # This is a single-user lab. The output parent must be private to the
    # current UID; other processes running as that UID are part of the trust
    # boundary and must not mutate this directory while execution is running.
    parent = a.out.parent.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid()
            or stat.S_IMODE(parent.st_mode) & 0o077):
        raise ValueError("output parent must be a private current-UID directory")
    signed = bounded_read(a.signed, SIGNED_LEN, SIGNED_LEN)
    witness = bounded_read(a.bundle / "witness.bcs", WITNESS_MAX)
    observations = bounded_read(a.bundle / "observations.bcs", a.observations_size, a.observations_size)
    if sha3(signed) != SIGNED_SHA3 or sha3(witness) != a.witness_sha3 or sha3(observations) != a.observations_sha3:
        raise ValueError("independent input pin mismatch")
    receipt = (bcs_vec(DOMAIN) + bcs_vec(ROOT) + VERSION.to_bytes(8, "little")
               + bcs_vec(bytes.fromhex(SIGNED_SHA3)) + bcs_vec(bytes.fromhex(a.witness_sha3))
               + bcs_vec(bytes.fromhex(a.observations_sha3)))
    if bounded_read(a.bundle / "receipt.bcs", len(receipt), len(receipt)) != receipt:
        raise ValueError("receipt does not bind pinned parent and exact inputs")
    # The binaries are operator-pinned; copies avoid a source-file replacement
    # between hashing and execution. This does not establish ELF provenance.
    elf = bounded_read(a.elf, ELF_SIZE, ELF_SIZE)
    runner = bounded_read(a.gas_host, HOST_SIZE, HOST_SIZE)
    interpreter = bounded_read(a.interpreter, INTERPRETER_SIZE, INTERPRETER_SIZE)
    if (hashlib.sha256(elf).hexdigest() != a.elf_sha256
            or hashlib.sha256(runner).hexdigest() != a.gas_host_sha256
            or hashlib.sha256(interpreter).hexdigest() != a.interpreter_sha256):
        raise ValueError("ELF or runner binary pin mismatch")
    a.out.mkdir(mode=0o700)
    for name, data, mode in [("guest.elf", elf, 0o600), ("gas-host", runner, 0o700),
                             ("interpreter", interpreter, 0o700),
                             ("witness.bcs", witness, 0o600), ("signed.bcs", signed, 0o600),
                             ("observations.bcs", observations, 0o600), ("receipt.bcs", receipt, 0o600)]:
        write_new(a.out / name, data, mode)
    # The guest public tuple ends in the independently pinned BCS observation
    # tuple. All other fields have fixed lengths for this 24-transaction lab.
    public_size = (len(bcs_vec(b"ranvier/lab-open-user-publish/v1"))
                   + len(bcs_vec(ROOT)) + 8 + 2 * len(bcs_vec(bytes(32)))
                   + len(bcs_vec(bytes(ORACLE_OUTPUT_SIZE)))
                   + 1 + 24 * (len(bcs_vec(bytes(32))) + 8)
                   + OBSERVATIONS_SIZE)
    stdout_path = a.out / "pgu.stdout.log"
    args = ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)",
            str((a.out / "gas-host").resolve()), str((a.out / "guest.elf").resolve()),
            str((a.out / "witness.bcs").resolve()), str((a.out / "signed.bcs").resolve())]
    # Bound output while the child runs, not only after it exits.
    stdout_max = 2 * public_size + 128
    run_capped(args, a.out, stdout_max, "pgu")
    # Parse exactly one bounded stdout line, never a substring of merged logs.
    report = bounded_read(stdout_path, stdout_max).decode("ascii")
    # Reviewed SP1 6.10 host source SHA-256:
    # 6bc43b3854e95ddfa4074bafe7cd3893b4651710dced11edb948db050702aeec.
    # Its CLI accepts ELF followed by one or more raw stdin records.
    match = re.fullmatch(
        r"pgu=([0-9]{1,20}) instructions=([0-9]{1,20}) exit=0 public_hex=([0-9a-f]+)\n",
        report,
    )
    if match is None or len(match.group(3)) != 2 * public_size:
        raise RuntimeError("invalid or oversized gas report; see retained logs")
    gas, instructions, public_hex = match.groups()
    public = bytes.fromhex(public_hex)
    expected_prefix = (bcs_vec(b"ranvier/lab-open-user-publish/v1") + bcs_vec(ROOT)
                       + VERSION.to_bytes(8, "little") + bcs_vec(bytes.fromhex(SIGNED_SHA3))
                       + bcs_vec(bytes.fromhex(PROFILE_SHA3)))
    if not public.startswith(expected_prefix):
        raise RuntimeError("guest public values do not match independently fixed lab context")
    write_new(a.out / "guest.public", public)
    # Independently measure SP1 interpreter global_clk on the same copied ELF
    # and exact same ordered input bytes; do not equate instructions with cycles.
    interpreter_public = a.out / "interpreter.public"
    interpreter_args = ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)"] + file_limited_command(
        [str((a.out / "interpreter").resolve()), str((a.out / "guest.elf").resolve()),
         str(interpreter_public.resolve()), str((a.out / "witness.bcs").resolve()),
         str((a.out / "signed.bcs").resolve())], public_size)
    run_capped(interpreter_args, a.out, STDERR_MAX, "interpreter")
    compare_interpreter_public(interpreter_public, public)
    interpreter_log = bounded_read(a.out / "interpreter.stderr.log", STDERR_MAX).decode("utf-8")
    clocks = re.findall(r"^SP1 execution: exit=0, global_clk=([0-9]{1,20}), elapsed_ms=[0-9]{1,20}, public_bytes=([0-9]{1,20})$", interpreter_log, re.MULTILINE)
    if len(clocks) != 1 or int(clocks[0][1]) != public_size:
        raise RuntimeError("missing successful interpreter report; see retained logs")
    global_clk = clocks[0][0]
    # Completion marker is published last. Any directory without it is an
    # incomplete or failed attempt and must not be consumed as a success.
    result = (f"exit=0 global_clk={global_clk} instructions={instructions} pgu={gas} "
              f"public_bytes={len(public)} public_sha256={hashlib.sha256(public).hexdigest()} "
              f"elf_sha256={a.elf_sha256} gas_host_sha256={a.gas_host_sha256} "
              f"interpreter_sha256={a.interpreter_sha256}\n")
    publish_completion(a.out, result.encode("ascii"))
    print(result, end="")
    print("Local execution only; compare guest.public with independently pinned oracle before any parity claim.")


if __name__ == "__main__":
    main()
