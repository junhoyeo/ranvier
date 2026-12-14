#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate exact Q128 factors and prove all Q64 results by decimal intervals.

Each factor is floor(2^128 * sqrt((10001/10000)^tick)), computed
with integer square root. Multiplication also rounds down at Q128. The
interval sweep independently encloses the exact irrational result using
90-digit directed decimal arithmetic. If the two interval endpoints do
not have the same integer part, or the implementation differs, fail.
"""
import argparse
from decimal import Context, Decimal, ROUND_FLOOR, ROUND_CEILING
from math import isqrt
from pathlib import Path
from string import Template
import sys

BOUND = 443636
Q = 128
MOVE_TESTS = Path(__file__).resolve().parents[1] / "move-packages/ranvier-clmm/sources/tick_cleanroom_tests.move"
TEMPLATE = Path(__file__).with_name("clmm_tick_tests.move.in")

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
    base = Decimal("1.0001")
    center = loctx.sqrt(base)
    low_step, high_step = loctx.next_minus(center), hictx.next_plus(center)
    for sign, factors in ((1, POS), (-1, NEG)):
        low, high = Decimal(2**64), Decimal(2**64)
        if sign < 0:
            step_lo = loctx.divide(Decimal(1), high_step)
            step_hi = hictx.divide(Decimal(1), low_step)
        else:
            step_lo, step_hi = low_step, high_step
        previous = None
        for n in range(BOUND + 1):
            tick = sign * n
            expected = int(low)
            if low > high or expected != int(high):
                raise ValueError(f"tick {tick}: interval does not determine one Q64 floor")
            got = calculate(n, factors)
            if got != expected:
                raise ValueError(f"tick {tick}: Q128 factors give {got}, expected {expected}")
            if previous is not None and sign * (got - previous) <= 0:
                raise ValueError(f"tick {tick}: represented prices are not strictly increasing with tick")
            previous = got
            if tick in selected:
                samples[tick] = expected
            low = loctx.multiply(low, step_lo)
            high = hictx.multiply(high, step_hi)
    return sorted(samples.items())


def call(name, tick, value):
    return f"{name}({str(tick < 0).lower()}, {abs(tick)}, {value});"


def move_tests(samples):
    # Keep the established test corpus: 100 forward samples per function,
    # and every 40th sample for the inverse (whose maximum price is excluded).
    groups = []
    for i in range(0, len(samples), 100):
        rows = ["        " + call("check", t, p) for t, p in samples[i:i + 100]]
        groups.append("\n".join(["    #[test]", f"    fun vectors_{i // 100}() {{", *rows, "    }"]))
    inverse = ["        " + call("check_inverse", t, p) for t, p in samples[::40] if t < BOUND]
    text = Template(TEMPLATE.read_text(encoding="utf-8")).substitute(
        forward_tests="\n".join(groups), inverse_calls="\n".join(inverse),
        outside_tick=BOUND + 1, below_min_price=samples[0][1] - 1, max_price=samples[-1][1],
    )
    return text.encode("utf-8"), len(inverse)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--vectors", action="store_true", help="print the sampled forward check calls")
    mode.add_argument("--emit-move", action="store_true", help="emit the complete generated Move test module")
    mode.add_argument("--check", nargs="?", const=MOVE_TESTS, type=Path, metavar="FILE",
                      help="compare the generated Move test module with FILE (default: the tracked file)")
    args = parser.parse_args()
    samples = sweep()
    if args.emit_move or args.check is not None:
        generated, inverse_count = move_tests(samples)
        if args.emit_move:
            sys.stdout.buffer.write(generated)
        elif not args.check.is_file() or args.check.read_bytes() != generated:
            raise SystemExit(f"missing or different generated tick tests: {args.check}")
        else:
            print(f"Verified {2 * BOUND + 1} forward ticks and {2 * BOUND} increasing price intervals; "
                  f"matched {len(samples)} forward and {inverse_count} inverse sample vectors in {args.check.name}")
        return
    print("POS =", POS)
    print("NEG =", NEG)
    print(f"Verified every tick in [-{BOUND}, {BOUND}] against directed intervals")
    if args.vectors:
        for tick, value in samples:
            print(call("check", tick, value))


if __name__ == "__main__":
    main()
