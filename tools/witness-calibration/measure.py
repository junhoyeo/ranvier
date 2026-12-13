#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Descriptive witness-size secants from fully pinned, operator-measured cells.

Input JSON: {"cells": [{"name", "witness": PATH, "witness_sha3", "pgu",
"root", "version", "signed_sha3", "module_sha3", "blob_bytes", "elf_sha256"}]}.
Every field is required; none defaults to a "clean control". Witness bytes and
length come from the file, which must match its pin. pgu is a number measured
elsewhere (this tool runs no VM or prover). Each pair of cells reports the
secant Delta PGU / Delta witness bytes and every pinned field that differs.
An optional second argument names another integer field, for example "clk" for
the SP1 execution clock, and that field is required instead of pgu.
Cells with differing roots or witness contents are confounded; the output is
not a price, cap or policy value.
"""
import itertools
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from make_case import hash32  # noqa: E402
from preflight import WITNESS_MAX, read_regular, sha3  # noqa: E402

HASHES = ("witness_sha3", "root", "signed_sha3", "module_sha3", "elf_sha256")
CONTROLS = ("root", "version", "blob_bytes", "signed_sha3", "module_sha3", "elf_sha256")


def load_cells(path, metric="pgu"):
    path = Path(path)
    spec = json.loads(read_regular(path, 1 << 20))
    cells = []
    for c in spec["cells"]:
        for key in ("name", "witness", metric, "version", "blob_bytes") + HASHES:
            if key not in c:
                raise ValueError(f"cell {c.get('name')!r} missing required field {key}")
        for key in HASHES:
            hash32(c[key])
        for key in (metric, "version", "blob_bytes"):
            if type(c[key]) is not int or c[key] < 0:
                raise ValueError(f"{key} must be a nonnegative integer: {c['name']}")
        data = read_regular(path.parent / c["witness"], WITNESS_MAX)
        if sha3(data) != hash32(c["witness_sha3"]):
            raise ValueError(f"witness pin mismatch: {c['name']}")
        cells.append({**c, "witness_bytes": len(data)})
    if len({c["name"] for c in cells}) != len(cells):
        raise ValueError("duplicate cell name")
    return cells


def secants(cells, metric="pgu"):
    out = []
    for a, b in itertools.combinations(sorted(cells, key=lambda c: c["witness_bytes"]), 2):
        db = b["witness_bytes"] - a["witness_bytes"]
        if db == 0:
            continue
        diff = [k for k in CONTROLS if a[k] != b[k]]
        if a["witness_sha3"] != b["witness_sha3"]:
            diff.append("witness_contents")
        out.append({"from": a["name"], "to": b["name"], "metric": metric, "delta_bytes": db,
                    "delta": b[metric] - a[metric], "per_byte": (b[metric] - a[metric]) / db,
                    "differs": diff, "confounded": bool(diff)})
    return out


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: measure.py CELLS.json [METRIC]")
    metric = sys.argv[2] if len(sys.argv) == 3 else "pgu"
    cells = load_cells(sys.argv[1], metric)
    json.dump({"note": "descriptive secants only; not a cost schedule or cap",
               "cells": [{k: v for k, v in c.items() if k != "witness"} for c in cells],
               "secants": secants(cells, metric)}, sys.stdout, indent=2, sort_keys=True)
    print()


if __name__ == "__main__":
    main()
