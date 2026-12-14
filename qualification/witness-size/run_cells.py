#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Orchestrate the #309 witness-size cells. It builds nothing and proves nothing.

Subcommands (every output path must be new):

  pins     check the pinned inputs and write one JSON record
  compile  compile the probe package against the materialized framework sources
  cross    re-run the measured batch with the retained qualified native tool and compare
  guest    run one cell's request on the exact ELF with the three execute-only hosts
  controls run a cell's omitted/extra opening and cap + 1 requests and require rejection
  report   combine cells into a table and the input of tools/witness-calibration/measure.py

The cells themselves come from `examples/witness_size_cells.rs`. The hashes that
`pins` compares against come from the command line, never from the file they check.
"""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SEED = 0x5C

P = 2**255 - 19
D = (-121665 * pow(121666, P - 2, P)) % P
BY = 4 * pow(5, P - 2, P) % P


def _x(y, sign):
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    return P - x if x & 1 != sign else x


def _add(p, q):
    a, b = (p[1] - p[0]) * (q[1] - q[0]) % P, (p[1] + p[0]) * (q[1] + q[0]) % P
    c, d = 2 * p[3] * q[3] * D % P, 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def sender_address(seed_byte):
    """Aptos address of the public test key [seed_byte; 32] (Ed25519, RFC 8032)."""
    h = hashlib.sha512(bytes([seed_byte]) * 32).digest()
    scalar = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    point, base = (0, 1, 1, 0), (_x(BY, 0), BY, 1, _x(BY, 0) * BY % P)
    while scalar:
        if scalar & 1:
            point = _add(point, base)
        base = _add(base, base)
        scalar >>= 1
    zi = pow(point[2], P - 2, P)
    x, y = point[0] * zi % P, point[1] * zi % P
    public = (y | ((x & 1) << 255)).to_bytes(32, "little")
    return hashlib.sha3_256(public + b"\x00").hexdigest()


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def sha3(path):
    return hashlib.sha3_256(Path(path).read_bytes()).hexdigest()


def write_new(path, text):
    with open(path, "x") as f:
        f.write(text)


def run(argv, **kw):
    start = time.monotonic()
    done = subprocess.run([str(a) for a in argv], capture_output=True, text=True, **kw)
    return done, time.monotonic() - start


def cmd_pins(a):
    record = {
        "elf_sha256": sha256(a.elf),
        "parent_sha256": sha256(a.parent),
        "profile_sha3": sha3(a.profile),
        "aptos_cli_sha256": sha256(a.aptos),
    }
    expected = {
        "elf_sha256": a.elf_sha256,
        "parent_sha256": a.parent_sha256,
        "profile_sha3": a.profile_sha3,
        "aptos_cli_sha256": a.aptos_sha256,
    }
    for key, want in expected.items():
        if record[key] != want:
            sys.exit(f"pin mismatch {key}: {record[key]} != {want}")
    mine = json.loads(Path(a.sources, "source-sha3.json").read_text())
    kept = json.loads(Path(a.retained_source_sha3).read_text())
    if mine != kept:
        sys.exit("materialized framework sources differ from the qualified candidate's")
    record["source_files"] = len(mine)
    version = run([a.aptos, "--version"])[0].stdout.strip()
    record["aptos_cli_version"] = version
    write_new(a.out, json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps(record, indent=2, sort_keys=True))


def cmd_compile(a):
    # The package resolves `../aptos-move/framework/...`, so it sits next to the framework tree.
    out = Path(a.sources) / "witness-probe"
    shutil.copytree(ROOT / "qualification/witness-size/move", out)
    address = sender_address(SEED)
    done, _ = run(
        [a.aptos, "move", "compile", "--package-dir", out, "--skip-fetch-latest-git-deps",
         "--save-metadata", "--named-addresses", f"probe=0x{address}"],
        env={"APTOS_DISABLE_TELEMETRY": "true", "PATH": "/usr/bin:/bin"},
    )
    if done.returncode:
        sys.exit(done.stdout + done.stderr)
    build = out / "build/WitnessSizeProbe"
    record = {
        "sender": f"0x{address}",
        "module_sha3": sha3(build / "bytecode_modules/witness_probe.mv"),
        "metadata_sha3": sha3(build / "package-metadata.bcs"),
        "module_bytes": (build / "bytecode_modules/witness_probe.mv").stat().st_size,
        "package_dir": str(build),
    }
    write_new(out / "probe.json", json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps(record, indent=2, sort_keys=True))


def parse_hosts(execute, gas, matched):
    clk = re.search(r"global_clk=(\d+)", execute.stderr)
    pgu = re.search(r"pgu=(\d+) instructions=(\d+) exit=(\d+) public_hex=([0-9a-f]*)", gas.stdout)
    if not clk or not pgu or int(pgu[3]) != 0:
        sys.exit("missing execution counters or nonzero guest exit")
    syscalls = {m[0]: int(m[1]) for m in re.findall(r"syscall=(\S+) count=(\d+)", gas.stdout)}
    return {
        "global_clk": int(clk[1]),
        "pgu": int(pgu[1]),
        "instructions": int(pgu[2]),
        "gas_host_public_hex": pgu[4],
        "syscalls": syscalls,
        "retained_runner": matched.stdout.strip(),
    }


def cmd_guest(a):
    cell = Path(a.cell)
    request, reference = cell / "request.bcs", cell / "public-values.bin"
    if a.repeat < 2:
        sys.exit("guest measurements need at least two runs")
    runs = []
    for i in range(a.repeat):
        tmp = Path(a.out) / f"run{i}"
        tmp.mkdir(parents=True)
        matched, t_matched = run([a.runner, "--execute-only", a.elf, reference, tmp / "runner-public.bin", request])
        execute, t_execute = run([a.execute_host, a.elf, tmp / "execute-public.bin", request])
        gas, t_gas = run([a.gas_host, a.elf, request])
        for name, done in (("runner", matched), ("execute", execute), ("gas", gas)):
            if done.returncode:
                sys.exit(f"{name} host failed: {done.stdout}{done.stderr}")
        row = parse_hosts(execute, gas, matched)
        want = reference.read_bytes()
        row["public_equal"] = {
            "retained_runner": (tmp / "runner-public.bin").read_bytes() == want,
            "execute_host": (tmp / "execute-public.bin").read_bytes() == want,
            "gas_host": row["gas_host_public_hex"] == want.hex(),
        }
        row["seconds"] = {"retained_runner": t_matched, "execute_host": t_execute, "gas_host": t_gas}
        runs.append(row)
        if not all(row["public_equal"].values()):
            sys.exit(f"public values differ from the cold reference: {row['public_equal']}")
    keys = ("global_clk", "pgu", "instructions")
    record = {
        "cell": cell.name,
        "elf_sha256": sha256(a.elf),
        "request_sha256": sha256(request),
        "reference_public_sha256": sha256(reference),
        "runs": runs,
        "identical_across_runs": all(r[k] == runs[0][k] for r in runs for k in keys),
    }
    write_new(Path(a.out) / "rv64.json", json.dumps(record, indent=2, sort_keys=True) + "\n")
    if not record["identical_across_runs"]:
        sys.exit("repeated execution counters differ")
    print(json.dumps({k: v for k, v in record.items() if k != "runs"} | {"runs": [
        {k: r[k] for k in keys} for r in runs]}, indent=2))


def cmd_cross(a):
    """Re-run the measured batch with the retained qualified native tool and compare bytes."""
    cell, out = Path(a.cell), Path(a.out)
    done, seconds = run([a.native, "capture", a.profile, cell / "pre-parent.bcs", cell / "context.json",
                         cell / "envelope.bcs", out])
    if done.returncode:
        sys.exit(done.stdout + done.stderr)
    record = {
        "cell": cell.name,
        "native_sha256": sha256(a.native),
        "seconds": seconds,
        "request_equal": (out / "request.bcs").read_bytes() == (cell / "request.bcs").read_bytes(),
        "public_values_equal": (out / "public-values.bin").read_bytes() == (cell / "public-values.bin").read_bytes(),
    }
    write_new(out / "cross.json", json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps(record, indent=2))
    if not (record["request_equal"] and record["public_values_equal"]):
        sys.exit("the retained native tool disagrees with the cell")


def cmd_controls(a):
    cell = Path(a.cell)
    Path(a.out).mkdir(parents=True)
    results = []
    for request in sorted(cell.glob("request-*.bcs")):
        out = Path(a.out) / f"{request.stem}.public"
        done, _ = run([a.execute_host, a.elf, out, request])
        results.append({
            "request": request.name,
            "bytes": request.stat().st_size,
            "exit_code": done.returncode,
            "public_file_written": out.exists(),
        })
    record = {"cell": cell.name, "elf_sha256": sha256(a.elf), "controls": results,
              "all_rejected": all(r["exit_code"] != 0 and not r["public_file_written"] for r in results)}
    write_new(Path(a.out) / "controls.json", json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps(record, indent=2))
    if not record["all_rejected"] or not results:
        sys.exit("a control was accepted, or none was found")


def cmd_report(a):
    probe = json.loads(Path(a.probe).read_text())
    cells, table = [], []
    cohort = None
    for name, cell_dir, rv64 in (c.split("=") for c in a.cell):
        meta = json.loads(Path(cell_dir, "cell.json").read_text())
        run0 = json.loads(Path(rv64, "rv64.json").read_text())
        cell = Path(cell_dir)
        measured = meta["measured"]
        public = cell / "public-values.bin"
        if (sha256(cell / "request.bcs") != run0["request_sha256"]
                or sha256(public) != run0["reference_public_sha256"]):
            sys.exit(f"{name}: RV64 request or public values do not match the supplied cell")
        if (public.read_bytes() != (cell / "cold-public-values.bin").read_bytes()
                or sha3(public) != measured["public_values_sha3"]
                or sha3(cell / "witness.bcs") != measured["witness"]["sha3"]
                or (cell / "witness.bcs").stat().st_size != measured["witness"]["bytes"]
                or probe["module_sha3"] != measured["module_sha3"]):
            sys.exit(f"{name}: cell artifacts do not match measured metadata or probe")
        runs = run0["runs"]
        if (len(runs) < 2 or not run0["identical_across_runs"]
                or len({(r["global_clk"], r["pgu"], r["instructions"]) for r in runs}) != 1
                or any(r["public_equal"] != {"retained_runner": True, "execute_host": True, "gas_host": True}
                       for r in runs)):
            sys.exit(f"{name}: repeated host counters or public values do not agree")
        matched = (run0["elf_sha256"], meta["profile_sha3"], measured["signed_sha3"],
                   measured["context"]["pre_version"])
        if cohort is not None and matched != cohort:
            sys.exit(f"{name}: cells differ in ELF, profile, signed read, or parent version")
        cohort = matched
        row = runs[0]
        cells.append({
            "name": name, "witness": str(Path(cell_dir, "witness.bcs").resolve()),
            "witness_sha3": measured["witness"]["sha3"], "pgu": row["pgu"], "clk": row["global_clk"],
            "root": measured["context"]["pre_root"], "version": measured["context"]["pre_version"],
            "signed_sha3": measured["signed_sha3"], "module_sha3": probe["module_sha3"],
            "blob_bytes": meta["seeded_bytes"], "elf_sha256": run0["elf_sha256"],
        })
        table.append((name, meta, measured, row))
    write_new(a.cells_json, json.dumps({"cells": cells}, indent=2) + "\n")
    lines = ["| Cell | Seeded bytes | Witness bytes | Rows | Proof nodes | PGU | global_clk | Exec / IO gas | Model proving cost |",
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |"]
    for name, meta, m, row in table:
        fee = m["fee"]
        lines.append(
            f"| {name} | {meta['seeded_bytes']:,} | {m['witness']['bytes']:,} | {m['witness']['rows']} | "
            f"{m['witness']['proof_nodes']:,} | {row['pgu']:,} | {row['global_clk']:,} | "
            f"{fee['execution_gas']} / {fee['io_gas']} | {int(m['proving_cost_total']):,} |")
    write_new(a.table, "\n".join(lines) + "\n")
    print("\n".join(lines))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("pins")
    for name in ("elf", "parent", "profile", "aptos", "sources", "retained-source-sha3", "out"):
        s.add_argument(f"--{name}", required=True)
    for name in ("elf-sha256", "parent-sha256", "profile-sha3", "aptos-sha256"):
        s.add_argument(f"--{name}", required=True)
    s.set_defaults(fn=cmd_pins)
    s = sub.add_parser("compile")
    s.add_argument("--aptos", required=True)
    s.add_argument("--sources", required=True, help="materialized framework sources; gains witness-probe/")
    s.set_defaults(fn=cmd_compile)
    s = sub.add_parser("guest")
    for name in ("cell", "elf", "runner", "execute-host", "gas-host", "out"):
        s.add_argument(f"--{name}", required=True)
    s.add_argument("--repeat", type=int, default=2)
    s.set_defaults(fn=cmd_guest)
    s = sub.add_parser("cross")
    for name in ("cell", "native", "profile", "out"):
        s.add_argument(f"--{name}", required=True)
    s.set_defaults(fn=cmd_cross)
    s = sub.add_parser("controls")
    for name in ("cell", "elf", "execute-host", "out"):
        s.add_argument(f"--{name}", required=True)
    s.set_defaults(fn=cmd_controls)
    s = sub.add_parser("report")
    s.add_argument("--probe", required=True)
    s.add_argument("--cell", action="append", required=True, help="NAME=CELL_DIR=RV64_DIR")
    s.add_argument("--cells-json", required=True)
    s.add_argument("--table", required=True)
    s.set_defaults(fn=cmd_report)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
