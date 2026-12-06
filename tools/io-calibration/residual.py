#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Calculate a descriptive W-covarying residual from two recorded cases."""
import json
import sys
from fractions import Fraction
from pathlib import Path


def calculate(low, high):
    fields = ("pgu", "witness_bytes", "execution_gas", "io_gas")
    for case in (low, high):
        for field in fields:
            if type(case[field]) is not int or case[field] < 0:
                raise ValueError(f"{field} must be a nonnegative integer")
    delta = {field: high[field] - low[field] for field in fields}
    if delta["io_gas"] == 0:
        raise ValueError("I/O gas delta is zero; residual is undefined")
    numerator = delta["pgu"] - 119 * delta["witness_bytes"] - 1_237_514 * delta["execution_gas"]
    value = Fraction(numerator, delta["io_gas"])
    return {"delta": delta, "numerator": numerator, "denominator": delta["io_gas"],
            "residual_fraction": f"{value.numerator}/{value.denominator}",
            "interpretation": "W-covarying descriptive residual, not a causal I/O estimate"}


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: residual.py LOW.json HIGH.json")
    low, high = (json.loads(Path(arg).read_text()) for arg in sys.argv[1:])
    print(json.dumps(calculate(low, high), indent=2))


if __name__ == "__main__":
    main()
