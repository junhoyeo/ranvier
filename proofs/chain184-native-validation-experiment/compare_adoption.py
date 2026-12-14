#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare synthetic-matrix reports of the native-validation research tests.

Each argument is a report directory written by one build of
`native_validation_adoption` (`RANVIER_NATIVE_ADOPTION_OUT`). The first is the
baseline build, every other one is compared with it. The set of cases, the
transaction counts and the outputs must be equal; anything missing, extra or
malformed fails. Reads are compared and classified but never decide the exit
status: equal outputs do not establish ordered-read parity, and this script does
not claim it.
"""
import argparse
import json
import sys
from pathlib import Path

FIELDS = ("case", "skipped", "error", "txns", "statuses", "output_digests",
          "block_digest", "reads", "violations", "parallel_equals_serial", "chain_equals_block")
LISTS = ("statuses", "output_digests", "reads")


def load(directory):
    rows = {}
    for path in sorted(Path(directory).glob("*.json")):
        if path.name in ("summary.json", "census.json"):
            continue
        row = json.loads(path.read_text())
        absent = [field for field in FIELDS if field not in row]
        if absent:
            raise SystemExit(f"{path}: missing fields {absent}")
        if row["case"] in rows:
            raise SystemExit(f"{path}: duplicate case {row['case']}")
        rows[row["case"]] = row
    summary = json.loads((Path(directory) / "summary.json").read_text())
    if summary["runs"] != len(rows) or summary["skipped"] or summary["problems"]:
        raise SystemExit(f"{directory}: incomplete or unsuccessful matrix summary")
    return rows


def shape_problem(row):
    """A finished run reports one entry per transaction in every list."""
    if (row["skipped"] or row["error"] or row["violations"] or row["txns"] <= 0
            or row["parallel_equals_serial"] is not True or row["chain_equals_block"] is not True):
        return "case did not complete all serial and parallel comparisons"
    for field in LISTS:
        if len(row[field]) != row["txns"]:
            return f"{field} has {len(row[field])} entries for {row['txns']} transactions"
    return None


def key_of(read):
    return read.split(" ", 1)[1]


def classify(base, other):
    if base == other:
        return "identical"
    base_keys, other_keys = [key_of(r) for r in base], [key_of(r) for r in other]
    if base_keys == other_keys:
        return "same keys, different read kinds"
    base_set, other_set = set(base_keys), set(other_keys)
    if base_set == other_set:
        return "same key set, different order or repeats"
    if other_set < base_set:
        return "overlay reads a strict subset"
    if base_set < other_set:
        return "overlay reads a strict superset"
    return "key sets differ both ways"


def compare(base_rows, other_rows):
    result = {"output_mismatches": [], "shape_problems": [], "read_classes": {},
              "read_differences": [], "missing": sorted(base_rows.keys() - other_rows.keys()),
              "extra": sorted(other_rows.keys() - base_rows.keys())}
    for case in sorted(base_rows.keys() & other_rows.keys()):
        base, other = base_rows[case], other_rows[case]
        shaped = True
        for side, row in (("baseline", base), ("other", other)):
            problem = shape_problem(row)
            if problem:
                shaped = False
                result["shape_problems"].append({"case": case, "report": side, "problem": problem})
        for field in ("skipped", "error", "txns", "statuses", "output_digests", "block_digest"):
            if base[field] != other[field]:
                result["output_mismatches"].append({"case": case, "field": field})
        if not shaped or base["skipped"] or other["skipped"] or base["error"] or other["error"]:
            continue
        if len(base["reads"]) != len(other["reads"]):
            continue
        for index, (b, o) in enumerate(zip(base["reads"], other["reads"], strict=True)):
            kind = classify(b, o)
            result["read_classes"][kind] = result["read_classes"].get(kind, 0) + 1
            if kind != "identical":
                result["read_differences"].append({
                    "case": case, "transaction": index, "class": kind,
                    "baseline_reads": len(b), "overlay_reads": len(o),
                    "only_baseline": sorted(set(map(key_of, b)) - set(map(key_of, o))),
                    "only_overlay": sorted(set(map(key_of, o)) - set(map(key_of, b))),
                })
    return result


def failed(result):
    return bool(result["output_mismatches"] or result["shape_problems"]
                or result["missing"] or result["extra"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("others", type=Path, nargs="+")
    parser.add_argument("--out", type=Path, help="write the full comparison here (must not exist)")
    args = parser.parse_args()
    base_rows = load(args.baseline)
    if not base_rows:
        raise SystemExit(f"no reports in {args.baseline}")
    full = {"baseline": str(args.baseline), "cases": len(base_rows), "comparisons": {}}
    bad = False
    for other in args.others:
        other_rows = load(other)
        if not other_rows:
            raise SystemExit(f"no reports in {other}")
        result = compare(base_rows, other_rows)
        full["comparisons"][str(other)] = result
        bad |= failed(result)
        print(f"{other}: {len(result['output_mismatches'])} output mismatches, "
              f"{len(result['shape_problems'])} malformed reports, "
              f"{len(result['missing'])} missing cases, {len(result['extra'])} extra cases")
        for kind, count in sorted(result["read_classes"].items()):
            print(f"  reads per transaction: {count:5d} {kind}")
        for name in ("output_mismatches", "shape_problems", "missing", "extra"):
            for item in result[name][:20]:
                print(f"  {name.upper()} {item}")
    if args.out:
        with args.out.open("x") as handle:
            json.dump(full, handle, indent=1, sort_keys=True)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
