#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prepare a separate relocated CLMM source with a state-writing diagnostic entry."""
import argparse
import subprocess
import sys
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("destination", type=Path)
parser.add_argument("publisher")
parser.add_argument("--staging-source", type=Path, required=True)
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
subprocess.run([sys.executable, str(root / "tools/generate_amm_guest_sources.py"),
                str(args.destination), args.publisher, "--staging-source", str(args.staging_source)], check=True)
pool = args.destination / "clmm/sources/pool.move"
text = pool.read_text()
needle = "    public fun diagnostic_version(): u64 { 1 }"
if text.count(needle) != 1:
    raise SystemExit("unexpected generated pool marker")
entry = """    struct TickDiagnostic has key { sqrt_price: u128 }
    public entry fun record_tick_zero(caller: &signer) {
        let sqrt_price = tick_math::get_sqrt_price_at_tick(i32::from(0));
        assert!(sqrt_price == 18446744073709551616, 72);
        move_to(caller, TickDiagnostic { sqrt_price });
    }
"""
pool.write_text(text.replace(needle, entry + needle))
print("Added state-writing tick-math entry to the initial CLMM pool module.")
