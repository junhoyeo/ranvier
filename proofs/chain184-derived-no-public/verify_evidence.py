#!/usr/bin/env python3
"""Check captured diagnostic artifacts, not the soundness of a proof."""
import ast
import hashlib
import json
from pathlib import Path
from native_fact_vector import payload

here = Path(__file__).resolve().parent
native = json.loads((here / "native-facts-source.json").read_text())
good = (here / "native-facts-v4.bin").read_bytes()
bad = (here / "native-facts-v4-mutated.bin").read_bytes()
assert payload(native) == good and len(good) == 1685
assert hashlib.sha256(good).hexdigest() == "46d5ff0738bb64961e59f87fbe9b0a8af152527e7875233741c67a8a22ed41e0"
assert bad == good[:-1] + bytes([good[-1] ^ 1])
for file, field in [("hardened-positive-v2-receipt.json", "diagnostic_comparison_passed"), ("hardened-negative-receipt.json", "negative_mismatch_rejected")]:
    r = json.loads((here / file).read_text())
    assert r[field] and r["monitor_attached"] and r["sample_count"] >= 2
    assert not r["proof_eligible"] and not r["public_file_exists"]
    assert r["interpreter_exit"] == 1 and r["guest_metrics"]["guest_exit"] == 1
    assert r["guest_metrics"]["public_bytes"] == 0 and r["comparison_marker"]
    assert r["failure_reason"] is None
for file in ["hardened_positive_v2_launcher.py", "hardened_negative_launcher.py", "build_supervisor.py"]:
    ast.parse((here / file).read_text())
source = (here / "src/main.rs").read_text()
assert "sp1_zkvm::io::commit" not in source
assert "NO-PUBLIC-OUTPUT chain184 derived diagnostic must never succeed" in source
print("PASS: diagnostic artifact consistency; no proof verification performed")
