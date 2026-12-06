#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Execute one independently pinned AMM lab fixture; no proof or finality.

Inputs/pins are supplied by an independent operator; a receipt is not an
oracle. Uses an independently pinned SP1 6.10 gas-host binary, under macOS
sandbox network denial. This is local diagnostic infrastructure only.
"""
import argparse
import hashlib
import os
import re
from pathlib import Path

ROOT = bytes.fromhex("3a437d36ed6a9b9dfd35b983f9026c41bf096ffc75cb60d1ca429cd0be42ce86")
VERSION = 2
SIGNED_LEN = 171_820
SIGNED_SHA3 = "e92dda86ff523ba9906055712dd2eb0ac17f03486ca45a2750256e8118952997"
# Existing WitnessState::MAX_WITNESS_BYTES; this is a lab input bound, not a
# qualified production consensus cap.
WITNESS_MAX = 8 * 1024 * 1024
DOMAIN = b"ranvier/amm-diagnostic-bundle/v1"


def hex_pin(value):
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("pins must be 32-byte lowercase hex")
    return value


def bounded_read(path, max_size, exact_size=None):
    # Inspect the opened file, not a separately resolved path; retain and use
    # exactly the bytes hashed here rather than reopening the source later.
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size > max_size or (exact_size is not None and size != exact_size):
            raise ValueError(f"invalid file size: {path}")
        data = f.read(max_size + 1)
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


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--elf", type=Path, required=True)
    p.add_argument("--elf-sha256", type=hex_pin, required=True)
    p.add_argument("--gas-host", type=Path, required=True)
    p.add_argument("--gas-host-sha256", type=hex_pin, required=True)
    p.add_argument("--signed", type=Path, required=True)
    p.add_argument("--bundle", type=Path, required=True)
    p.add_argument("--witness-sha3", type=hex_pin, required=True)
    p.add_argument("--observations-sha3", type=hex_pin, required=True)
    p.add_argument("--observations-size", type=int, required=True,
                   help="independently pinned exact byte length")
    p.add_argument("--out", type=Path, required=True, help="new output directory")
    a = p.parse_args()
    if a.observations_size <= 0:
        raise ValueError("invalid independently pinned observation length")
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
    elf = a.elf.read_bytes()
    runner = a.gas_host.read_bytes()
    if hashlib.sha256(elf).hexdigest() != a.elf_sha256 or hashlib.sha256(runner).hexdigest() != a.gas_host_sha256:
        raise ValueError("ELF or gas-host binary pin mismatch")
    a.out.mkdir(mode=0o700)
    for name, data, mode in [("guest.elf", elf, 0o600), ("gas-host", runner, 0o700),
                             ("witness.bcs", witness, 0o600), ("signed.bcs", signed, 0o600),
                             ("observations.bcs", observations, 0o600), ("receipt.bcs", receipt, 0o600)]:
        write_new(a.out / name, data, mode)
    log_path = a.out / "execution.log"
    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    args = ["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)",
            str((a.out / "gas-host").resolve()), str((a.out / "guest.elf").resolve()),
            str((a.out / "witness.bcs").resolve()), str((a.out / "signed.bcs").resolve())]
    actions = [(os.POSIX_SPAWN_DUP2, fd, 1), (os.POSIX_SPAWN_DUP2, fd, 2), (os.POSIX_SPAWN_CLOSE, fd)]
    try:
        pid = os.posix_spawn(args[0], args, os.environ.copy(), file_actions=actions)
    finally:
        os.close(fd)
    _, status = os.waitpid(pid, 0)
    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise RuntimeError("SP1 execute failed; see retained execution.log")
    # The independently pinned runner emits this single report line on stdout.
    log = log_path.read_text()
    matches = re.findall(r"gas=Some\((\d+)\) cycles=(\d+) exit=(\d+) touched_report=\d+ public_hex=([0-9a-f]+)", log)
    if len(matches) != 1 or matches[0][2] != "0":
        raise RuntimeError("missing successful gas report; see retained execution.log")
    gas, cycles, _, public_hex = matches[0]
    public = bytes.fromhex(public_hex)
    write_new(a.out / "guest.public", public)
    print(f"exit=0 cycles={cycles} pgu={gas} public_bytes={len(public)} "
          f"public_sha256={hashlib.sha256(public).hexdigest()}")
    print("Local execution only; compare guest.public with independently pinned oracle before any parity claim.")


if __name__ == "__main__":
    main()
