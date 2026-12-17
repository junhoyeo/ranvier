# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify a recorded SP1 swap, its finalized calls, contract code and balances offline."""

import argparse
import hashlib
import json
from pathlib import Path
import tempfile

from engine import ROOT
from finality import authenticate, check, verify_market, write_new
from verify import KEYS, verify
import capture_grandpa as grandpa

EVIDENCE = ROOT / "docs/evidence/autopilot-swap"
RUNTIME = ROOT / "qualification/subtensor-grandpa-finality/fixtures/subtensor.wasm"
VERIFIER = ROOT / "target/autopilot-frontier/debug/subtensor-frontier-receipt-qualification"
TRIE_VERIFIER = VERIFIER.with_name("read_proof")
TARGETS = {
    "policy": ("0x5cc307268a1393ab9a764a20dace848ab8275c46", "0x867fb76ba206040ea09e73f38eda307413d4966f"),
    "execution": ("0x970951a12f975e6762482aca81e57d5a2a4e73f4", "0xec69d4f48f4f1740976968fab9828d645ad1d77f"),
}


def expand(bundle, wasm):
    """Restore the shared spec-498 trie proof node, without loading any external paths."""
    capture = bundle["capture"]
    for stage in ("parent", "target"):
        nodes = capture[stage + "_code_proof"]["proof"]
        check(nodes.count("@spec-498") == 1, "Missing or duplicate runtime node")
        nodes[nodes.index("@spec-498")] = "0x" + wasm.hex()
    return capture


def verify_archive(root, verifier, kind="policy", trie_verifier=TRIE_VERIFIER):
    registry, market = TARGETS[kind]
    folder = root / ("private-finality" if kind == "policy" else "execution-finality")
    history = json.loads((root / f"private-{kind}.json").read_text())
    archive = folder / "verified-swap.json" if kind == "policy" else root / "verified-execution.json"
    check(hashlib.sha256(archive.read_bytes()).hexdigest() == history["archiveSha256"], "Wrong archive")
    proof = json.loads(archive.read_text())
    check(proof.setdefault("kind", kind) == kind, "Wrong proof profile")
    transaction = verify(proof, kind)
    print(f"Verified Groth16 {kind} proof for", transaction, flush=True)
    wasm = RUNTIME.read_bytes()
    check(hashlib.sha256(wasm).hexdigest() == history["runtimeWasmSha256"] == grandpa.SHA256, "Wrong runtime")
    check(history["genesis"] == grandpa.GENESIS, "Wrong genesis")
    if kind == "policy":
        (registration,) = [item for item in history["runs"] if item["path"] == "worker"]
        settlement = history["settlement"]
    else:
        registration, settlement = proof["privateReceipt"], proof["privateSettlement"]
    values = bytes.fromhex(proof["publicValues"][2:])
    check(
        registration["statementSha256"] == settlement["statementSha256"] == hashlib.sha256(values).hexdigest()
        and registration["registry"] == settlement["registry"] == registry
        and registration["programKey"] == KEYS[kind]
        and registration["id"] == "0x" + (values[:32] if kind == "policy" else values[78:110]).hex()
        and registration["status"] == "included-private"
        and settlement["status"] == "settled-private"
        and registration["chainId"] == settlement["chainId"] == 42
        and registration["runtime"] == settlement["runtime"] == 498
        and settlement["market"] == market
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

    recorded = history["finality"]
    check(
        recorded["checkpoint"] == tip["hash"]
        and recorded["number"] == tip["number"]
        and recorded["exportSha256"] == hashlib.sha256(export).hexdigest(),
        "Archive checkpoint differs from the exported history",
    )
    receipts = {}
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
            actual = authenticate(
                argparse.Namespace(
                    mined=receipt,
                    archive=archive,
                    capture=path,
                    finality=tmp,
                    out=tmp / name,
                    registry=registry if name == "registry" else None,
                    market=market if name == "market" else None,
                    kind=kind,
                    verifier=verifier,
                ),
                expected_checkpoint=tip["hash"],
            )
            receipts[name] = actual
            check(
                recorded[name]
                == {
                    "transaction": actual["transaction_hash"],
                    "blockHash": actual["block_hash"],
                    "stateRoot": actual["state_root"],
                }
                and record["gasUsed"] == int(actual["cumulative_gas_used"]),
                "Wrong finalized receipt metadata",
            )
            if "event" in record:
                check(
                    actual["logs"] == [{k: record["event"][k] for k in ("address", "topics", "data")}],
                    "Archive log differs from the proven event",
                )
    witnesses = {key: json.loads((folder / (key + ".json")).read_text()) for key in ("state", "code")}
    result = verify_market(witnesses, registration, settlement, proof, receipts, trie_verifier)
    check(result == recorded["marketProof"], "Wrong contract or market-state metadata")
    print("Private GRANDPA checkpoint:", tip["number"], tip["hash"])
    print("Authenticated deployments, vault and maker balances:", result["balances"], result["makerBalances"])
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verifier", type=Path, default=VERIFIER)
    parser.add_argument("--trie-verifier", type=Path, default=TRIE_VERIFIER)
    parser.add_argument("--kind", choices=KEYS, default="policy")
    args = parser.parse_args()
    verify_archive(EVIDENCE, args.verifier, args.kind, args.trie_verifier)
