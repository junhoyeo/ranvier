#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate exact Q128 factors and prove all Q64 results by decimal intervals.

Each factor is floor(2^128 * sqrt((10001/10000)^tick)), computed
with integer square root. Multiplication also rounds down at Q128. The
interval sweep independently encloses the exact irrational result using
90-digit directed decimal arithmetic. If the two interval endpoints do
not have the same integer part, or the implementation differs, fail.
"""
from decimal import Context, Decimal, ROUND_FLOOR, ROUND_CEILING
from math import isqrt
import sys

BOUND = 443636
Q = 128

def factor(tick):
    numerator, denominator = (10001, 10000) if tick >= 0 else (10000, 10001)
    t = abs(tick)
    return isqrt((pow(numerator, t) << (2 * Q)) // pow(denominator, t))

POS = [factor(1 << i) for i in range(19)]
NEG = [factor(-(1 << i)) for i in range(19)]

def calculate(n, factors):
    value = 1 << Q
    for i, f in enumerate(factors):
        if n & (1 << i):
            value = value * f >> Q
    return value >> (Q - 64)

def sweep():
    samples = {}
    selected = set(range(-BOUND, BOUND + 1, 997)) | {0, -1, 1, -BOUND, BOUND}
    selected |= {sign * (1 << bit) for bit in range(19) for sign in (-1, 1) if (1 << bit) <= BOUND}
    loctx = Context(prec=90, rounding=ROUND_FLOOR)
    hictx = Context(prec=90, rounding=ROUND_CEILING)
    # sqrt is correctly rounded to nearest; adjacent representable decimals
    # provide strict lower and upper bounds regardless of rounding direction.
    base = Decimal(10001) / Decimal(10000)
    center = loctx.sqrt(base)
    low_step, high_step = loctx.next_minus(center), hictx.next_plus(center)
    for sign, factors in ((1, POS), (-1, NEG)):
        low, high = Decimal(2**64), Decimal(2**64)
        if sign < 0:
            step_lo = loctx.divide(Decimal(1), high_step)
            step_hi = hictx.divide(Decimal(1), low_step)
        else:
            step_lo, step_hi = low_step, high_step
        for n in range(BOUND + 1):
            expected = int(low)
            assert expected == int(high), (sign*n, low, high)
            got = calculate(n, factors)
            assert got == expected, (sign*n, got, expected)
            if sign * n in selected:
                samples[sign * n] = expected
            low = loctx.multiply(low, step_lo)
            high = hictx.multiply(high, step_hi)
    print(f"Verified every tick in [-{BOUND}, {BOUND}] against directed intervals")
    if "--vectors" in sys.argv:
        for tick, value in sorted(samples.items()):
            print(f"check({str(tick < 0).lower()}, {abs(tick)}, {value});")

if __name__ == "__main__":
    print("POS =", POS)
    print("NEG =", NEG)
    sweep()
