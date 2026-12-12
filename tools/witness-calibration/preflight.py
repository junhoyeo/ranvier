#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Create bounded, pinned guest input copies. Does not execute or prove."""
import argparse
import hashlib
import os
import stat
from pathlib import Path
from make_case import hash32, u64
from compare_public import vec

WITNESS_MAX = 8 * 1024 * 1024  # Existing WitnessState limit, not a production cap.


def read_regular(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise ValueError(f"not a bounded regular file: {path}")
        value = f.read(maximum + 1)
        if len(value) != info.st_size:
            raise ValueError(f"file changed while reading: {path}")
        return value


def sha3(data):
    return hashlib.sha3_256(data).digest()


def write_new(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--case", type=Path, required=True)
    p.add_argument("--signed", type=Path, required=True)
    p.add_argument("--outputs", type=Path, required=True)
    p.add_argument("--bundle", type=Path, required=True)
    p.add_argument("--elf", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True, help="new directory")
    p.add_argument("--case-sha3", type=hash32, required=True)
    p.add_argument("--witness-sha3", type=hash32, required=True)
    p.add_argument("--witness-bytes", type=u64, required=True,
                   help="independently pinned exact witness length")
    p.add_argument("--observations-sha3", type=hash32, required=True)
    p.add_argument("--elf-sha256", type=hash32, required=True)
    p.add_argument("--max-signed-bytes", type=u64, required=True)
    p.add_argument("--max-output-bytes", type=u64, required=True)
    p.add_argument("--max-observation-bytes", type=u64, required=True)
    p.add_argument("--max-elf-bytes", type=u64, required=True)
    a = p.parse_args()
    if not all((a.max_signed_bytes, a.max_output_bytes, a.max_observation_bytes, a.max_elf_bytes,
                a.witness_bytes)) or a.witness_bytes > WITNESS_MAX:
        raise ValueError("positive operator limits and bounded witness length required")
    parent = a.out.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) & 0o077:
        raise ValueError("output parent must be a private current-user directory")
    case = read_regular(a.case, 280)
    signed = read_regular(a.signed, a.max_signed_bytes)
    outputs = read_regular(a.outputs, a.max_output_bytes)
    witness = read_regular(a.bundle / "witness.bcs", WITNESS_MAX)
    observations = read_regular(a.bundle / "observations.bcs", a.max_observation_bytes)
    elf = read_regular(a.elf, a.max_elf_bytes)
    if len(case) != 280 or sha3(case) != a.case_sha3:
        raise ValueError("case does not match independent pin")
    if (sha3(signed) != case[40:72] or len(signed) != int.from_bytes(case[72:80], "little")
        or sha3(outputs) != case[88:120] or len(witness) != a.witness_bytes or sha3(witness) != a.witness_sha3
        or sha3(observations) != a.observations_sha3
        or hashlib.sha256(elf).digest() != a.elf_sha256):
        raise ValueError("input, output, witness, observation or ELF pin mismatch")
    receipt = (vec(b"ranvier/amm-diagnostic-bundle/v1") + vec(case[:32]) + case[32:40]
        + vec(sha3(signed)) + vec(sha3(witness)) + vec(sha3(observations)))
    if read_regular(a.bundle / "receipt.bcs", len(receipt)) != receipt:
        raise ValueError("capture receipt does not match pinned inputs")
    a.out.mkdir(mode=0o700)
    for name, data in (("case.bcs", case), ("signed.bcs", signed), ("outputs.bcs", outputs),
                       ("witness.bcs", witness), ("observations.bcs", observations),
                       ("receipt.bcs", receipt), ("guest.elf", elf)):
        write_new(a.out / name, data)
    write_new(a.out / "PREFLIGHT", b"local pinned copies only; no execution or proof\n")
    print(f"prepared {a.out}; no VM execution, proof or chain authentication")


if __name__ == "__main__":
    main()
