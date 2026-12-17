# SPDX-License-Identifier: AGPL-3.0-or-later
"""Export the authenticated receipt pair without unrelated wallets' block bodies."""

from base64 import b64encode
import hashlib
import json
from pathlib import Path

from native_receipts import check
from market_code import CALLS
import capture_grandpa as grandpa

RUNTIME = Path(grandpa.__file__).parent / "fixtures/subtensor.wasm"
MAX_EXPORT = 2 * 1024 * 1024
MAX_BUNDLE = 3 * 1024 * 1024


def reduced_history(binary, history, targets):
    """Preserve every header, both authenticated bodies and only the final justification."""
    result = bytearray(binary[:8])
    offset = 8
    for row in history:
        end = offset + row["bytes"]
        header = row["header_scale"]
        check(binary[offset : offset + len(header)] == header, "Unexpected header encoding")
        result.extend(header)
        body = offset + len(header)
        if row["hash"] in targets:
            count, cursor = grandpa.read_compact(binary, body)
            for _ in range(count):
                length, cursor = grandpa.read_compact(binary, cursor)
                cursor += length
            check(cursor < end, "Truncated block body")
            result.extend(binary[body:cursor])
        else:
            result.append(0)
        if row["number"] == len(history):
            check(row["justifications"], "Missing final justification")
            result.append(1)
            result.extend(grandpa.compact(len(row["justifications"])))
            for engine, proof in row["justifications"]:
                result.extend(engine.encode() + grandpa.compact(len(proof)) + proof)
        else:
            result.append(0)
        offset = end
    check(offset == len(binary), "Export changed")
    return bytes(result)


def read_proof(value):
    # Only the RPC result fields needed by the verifier. Never serialize
    # native journals, filesystem references, full jobs, or request metadata.
    return {"at": value["at"], "proof": value["proof"]}


def compact_capture(path, runtime):
    item = json.loads(path.read_text())
    compact = {
        key: item[key]
        for key in (
            "block_hash",
            "header_scale",
            "extrinsic_index",
            "extrinsic_scale",
            "transaction_hash",
            "allowed_transaction_hashes",
        )
    }
    compact["receipt_proof"] = read_proof(item["receipt_proof"])
    for stage in ("parent", "target"):
        nodes = item[stage + "_code_proof"]["proof"]
        check(nodes.count(runtime) == 1, "Missing pinned runtime")
        nodes[nodes.index(runtime)] = "@spec-498"
        for kind in ("pending", "code"):
            field = f"{stage}_{kind}_proof"
            compact[field] = read_proof(item[field])
    return compact


def browser_evidence(workspace, checkpoint, history, result, witnesses):
    targets = {result["registryBlockHash"], result["marketBlockHash"]}
    check(len(targets) == 2, "Missing distinct receipt blocks")
    data = reduced_history((checkpoint / "export.bin").read_bytes(), history, targets)
    if len(data) > MAX_EXPORT:
        return None
    runtime = RUNTIME.read_bytes()
    check(hashlib.sha256(runtime).hexdigest() == grandpa.SHA256, "Wrong development runtime")
    encoded_runtime = "0x" + runtime.hex()
    captures = []
    witness = {}
    for role, contracts in CALLS.items():
        capture = compact_capture(workspace / (role + "-capture.json"), encoded_runtime)
        check(
            capture["transaction_hash"] == result[role + "TxHash"]
            and capture["block_hash"] == result[role + "BlockHash"],
            "Wrong browser receipt",
        )
        captures.append(capture)
        witness[role] = {}
        for side, stage in (("before", "parent"), ("after", "target")):
            witness[role][side] = {
                "storage": read_proof(witnesses["state"][role][side]["proof"]["result"]),
                "code": {
                    name: read_proof(witnesses["code"][role][stage][name]["result"]) for name in contracts
                },
            }
    bundle = {
        "version": 1,
        "transaction": result["transaction"],
        "kind": result["kind"],
        "checkpoint": result["checkpoint"],
        "export": b64encode(data).decode("ascii"),
        "captures": captures,
        "witness": witness,
    }
    return bundle if len(json.dumps(bundle, sort_keys=True, indent=2)) < MAX_BUNDLE else None
