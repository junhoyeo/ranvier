# SPDX-License-Identifier: AGPL-3.0-or-later
"""The offline tick verifier must not silently skip its arithmetic checks under -O."""

from pathlib import Path
import subprocess
import sys


SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


def test_optimized_interpreter_refuses_an_incorrect_q128_factor():
    program = """\
import generate_clmm_tick_constants as ticks
# Change only this interpreter's copy. The first positive tick now disagrees with the oracle.
ticks.POS[0] = 0
try:
    ticks.sweep()
except ValueError as exc:
    if not str(exc).startswith("tick 1:"):
        raise
else:
    raise SystemExit("accepted an incorrect Q128 factor")
"""
    subprocess.run([sys.executable, "-B", "-O", "-c", program], cwd=SCRIPTS, check=True)
