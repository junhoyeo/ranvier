# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify the archived policy proof and both private Subtensor events offline."""

import argparse
import hashlib
import json
from pathlib import Path
import tempfile

from engine import ROOT
from finality import authenticate, check, write_new
from verify import verify
import capture_grandpa as grandpa

EVIDENCE = ROOT / "docs/evidence/autopilot-swap"
RUNTIME = ROOT / "qualification/subtensor-grandpa-finality/fixtures/subtensor.wasm"
VERIFIER = ROOT / "target/autopilot-frontier/debug/subtensor-frontier-receipt-qualification"
TARGETS = {
    "registry": "0x5cc307268a1393ab9a764a20dace848ab8275c46",
    "market": "0x867fb76ba206040ea09e73f38eda307413d4966f",
}


def expand(bundle, wasm):
    """Restore the shared spec-498 trie proof node, without loading any external paths."""
    capture = bundle["capture"]
    for stage in ("parent", "target"):
        nodes = capture[stage + "_code_proof"]["proof"]
        check(nodes.count("@spec-498") == 1, "Missing or duplicate runtime node")
        nodes[nodes.index("@spec-498")] = "0x" + wasm.hex()
    return capture


def verify_archive(root, verifier):
    folder = root / "private-finality"
    history = json.loads((root / "private-policy.json").read_text())
    archive = folder / "verified-swap.json"
    check(hashlib.sha256(archive.read_bytes()).hexdigest() == history["archiveSha256"], "Wrong archive")
    proof = json.loads(archive.read_text())
    transaction = verify(proof, "policy")
    print("Verified Groth16 policy proof for", transaction, flush=True)
    wasm = RUNTIME.read_bytes()
    check(hashlib.sha256(wasm).hexdigest() == history["runtimeWasmSha256"] == grandpa.SHA256, "Wrong runtime")
    check(history["genesis"] == grandpa.GENESIS, "Wrong genesis")
    registration = next(item for item in history["runs"] if item["path"] == "worker")
    settlement = history["settlement"]
    check(
        registration["statementSha256"]
        == settlement["statementSha256"]
        == hashlib.sha256(bytes.fromhex(proof["publicValues"][2:])).hexdigest()
        and registration["registry"] == settlement["registry"] == TARGETS["registry"]
        and settlement["market"] == TARGETS["market"]
        and registration["transaction"] == settlement["transaction"] == transaction,
        "Unrelated receipt or settlement",
    )
    export = (folder / "export.bin").read_bytes()
    chain = grandpa.parse_export(export)
    tip = chain[-1]
    check(chain[0]["parent"] == grandpa.GENESIS, "Wrong parent")
    check(
        0 < registration["block"] < settlement["block"] <= tip["number"],
        "Checkpoint does not cover both events",
    )

    recorded = history.get("finality")
    if recorded is not None:
        check(
            recorded["checkpoint"] == tip["hash"]
            and recorded["number"] == tip["number"]
            and recorded["exportSha256"] == hashlib.sha256(export).hexdigest(),
            "Archive checkpoint differs from the exported history",
        )
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        (tmp / "export.bin").write_bytes(export)
        write_new(tmp / "capture.json", {"finalized_head": tip["hash"]})
        for name, record in (("registry", registration), ("market", settlement)):
            bundle = json.loads((folder / (name + ".json")).read_text())
            capture = expand(bundle, wasm)
            mined = bundle["mined"]
            check(
                mined["transactionHash"] == record["txHash"]
                and mined["blockHash"] == record["blockHash"]
                and int(mined["blockNumber"], 16) == record["block"]
                and chain[record["block"] - 1]["hash"] == capture["block_hash"],
                "Unexpected block or transaction",
            )
            receipt = tmp / (name + ".json")
            write_new(receipt, mined)
            write_new(receipt.with_suffix(".submitted.json"), bundle["submission"])
            path = tmp / (name + "-capture.json")
            write_new(path, capture)
            authenticate(
                argparse.Namespace(
                    mined=receipt,
                    archive=archive,
                    capture=path,
                    finality=tmp,
                    out=tmp / name,
                    registry=TARGETS["registry"] if name == "registry" else None,
                    market=TARGETS["market"] if name == "market" else None,
                    kind="policy",
                    verifier=verifier,
                )
            )
            actual = json.loads((tmp / name / "verified.json").read_text())["receipt"]
            if recorded is not None:
                check(
                    recorded[name]
                    == {
                        "transaction": actual["transaction_hash"],
                        "blockHash": actual["block_hash"],
                        "stateRoot": actual["state_root"],
                    },
                    "Wrong finalized receipt metadata",
                )
            check(
                actual["logs"] == [{k: record["event"][k] for k in ("address", "topics", "data")}],
                "Archive log differs from the proven event",
            )
    print("Private GRANDPA checkpoint:", tip["number"], tip["hash"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verifier", type=Path, default=VERIFIER)
    args = parser.parse_args()
    verify_archive(EVIDENCE, args.verifier)
