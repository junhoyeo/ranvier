#!/usr/bin/env python3
"""External golden checks; run with BINARY BASE SETUP NEW_CANDIDATE OLD_CANDIDATE."""
import json
import subprocess
import sys

binary, base, setup, candidate, old = sys.argv[1:]
EXPECTED_EXCLUSIONS = {
    "000000000000000000000000000000000000000000000000000000000000000001370100000000000000000000000000000000000000000000000000000000000000010b74616f5f6465706f73697408436f6e73756d656400",
    "00000000000000000000000000000000000000000000000000000000000000000a35020000000000000000000000000000000000000000000000000000000000000001066f626a6563740b4f626a65637447726f757000",
    "0028818d7441382063bd91379e67407917368a4adeacc36b9d11a7816882ce452735020000000000000000000000000000000000000000000000000000000000000001066f626a6563740b4f626a65637447726f757000",
    "006510ee87d908b32536010a3d2001b6f49b9cae3cd11af7c120109a55f24f1bd735020000000000000000000000000000000000000000000000000000000000000001066f626a6563740b4f626a65637447726f757000",
    "009de3fc7db628263d8472691cc156436279dd1ee54e33e41c46c8d4ed7a76143b35020000000000000000000000000000000000000000000000000000000000000001066f626a6563740b4f626a65637447726f757000",
}

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def run(path):
    return subprocess.run([binary, base, setup, path], text=True, capture_output=True, check=False)

positive = run(candidate)
require(positive.returncode == 0, positive.stderr)
report = json.loads(positive.stdout)
require(report["candidate_sha3"] == "0a471cf349af5907d95a600769ec7a1ab6b4c03dae5bc50fadedced353bf5647", "candidate hash")
require(report["candidate_root"] == "ae5c3b85624286b0b7718cb9a92311f3089f451ea1d4df94f9a7b0bd6b0447e7", "candidate root")
require(report["base_sha3"] == "927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923", "base hash")
require(report["setup_sha3"] == "ab7a6806d803aede0492c605a8e57bdd3f0e9373a8613a638f0b6d71f37a997c", "setup hash")
require(len(report["excluded_key_bcs_hex"]) == 5 and set(report["excluded_key_bcs_hex"]) == EXPECTED_EXCLUSIONS, "exclusion keys")
require(len(report["full_state_value_diff_key_bcs_hex"]) == 16, "full-StateValue difference count")
rows = [row for row in report["setup_metadata_rows"] if not row["excluded"] and (row["slot_deposit"] or row["bytes_deposit"])]
require(len(rows) == 11, "normalized nonzero metadata row count")
require((report["normalized_copied_slot_deposits"], report["normalized_copied_byte_deposits"]) == (440000, 354480), "deposit totals")
negative = run(old)
require(negative.returncode != 0 and "candidate has metadata" in negative.stderr, "historical candidate was not rejected for metadata")
print("golden positive and historical metadata negative: PASS")
