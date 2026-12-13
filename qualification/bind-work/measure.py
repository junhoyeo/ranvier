#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the two local execute-only hosts on the pinned bind fixture.

usage: measure.py ELF REQUEST EXECUTE_HOST GAS_HOST OUT.json

Every input is checked against pins.json before anything runs, and the public
values are checked after. No prover, key, node, RPC or network is used. The
record names files by role and digest only; no local path is written.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def pinned(path, expected, role, length=None):
    got = sha256(path)
    if got != expected or (length is not None and os.path.getsize(path) != length):
        raise SystemExit(f"{role} does not match its pin")
    return {"role": role, "sha256": got, "bytes": os.path.getsize(path)}


def execute_run(host, elf, request, pins):
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "public.bin")
        r = subprocess.run([host, elf, out, request], capture_output=True, text=True, check=True)
        m = re.search(r"exit=(\d+), global_clk=(\d+), elapsed_ms=\d+, public_bytes=(\d+)", r.stderr)
        if not m:
            raise SystemExit("execute host output not recognized")
        pv = pinned(out, pins["public_values"]["sha256"], "public_values", pins["public_values"]["bytes"])
        if int(m[1]) != 0 or int(m[3]) != pins["public_values"]["bytes"]:
            raise SystemExit("execute run exit or public length differs from pin")
        return {"exit": 0, "global_clk": int(m[2]), "public_bytes": pv["bytes"], "public_sha256": pv["sha256"]}


def gas_run(host, elf, request, pins):
    r = subprocess.run([host, elf, request], capture_output=True, text=True, check=True)
    m = re.search(r"^pgu=(\d+) instructions=(\d+) exit=(\d+) public_hex=([0-9a-f]*)$", r.stdout, re.M)
    if not m or int(m[3]) != 0:
        raise SystemExit("gas host output not recognized or guest exit nonzero")
    public = bytes.fromhex(m[4])
    if len(public) != pins["public_values"]["bytes"] or hashlib.sha256(public).hexdigest() != pins["public_values"]["sha256"]:
        raise SystemExit("gas host public values differ from pin")
    return {"pgu": int(m[1]), "sdk_instructions": int(m[2]), "exit": 0, "public_bytes": len(public),
            "public_sha256": pins["public_values"]["sha256"],
            "syscalls": {k: int(v) for k, v in re.findall(r"^syscall=(\S+) count=(\d+)$", r.stdout, re.M)}}


def main(argv):
    if len(argv) != 6:
        raise SystemExit(__doc__)
    elf, request, exec_host, gas_host, out = map(os.path.abspath, argv[1:])
    pins = json.loads((Path(HERE) / "pins.json").read_text())
    record = {
        "schema": "ranvier/bind-work-meter/v1",
        "guest_elf": pinned(elf, pins["guest_elf"]["sha256"], "guest_elf"),
        "request": pinned(request, pins["request"]["sha256"], "request", pins["request"]["bytes"]),
        "execute_host": pinned(exec_host, pins["execute_host_sha256"], "execute_host"),
        "gas_host": pinned(gas_host, pins["gas_host_sha256"], "gas_host"),
    }
    record["execute_runs"] = [execute_run(exec_host, elf, request, pins) for _ in range(2)]
    record["gas_run"] = gas_run(gas_host, elf, request, pins)
    with open(out, "x") as f:
        json.dump(record, f, indent=2, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main(sys.argv)
