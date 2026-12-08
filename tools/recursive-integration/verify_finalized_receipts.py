# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Capture and verify finalized #326 admission and deposit receipts.

``capture`` reads one already-mined transaction from the identity-checked
private native chain.  It records the block, Frontier receipt-proof inputs and
the independently reconstructed transaction intent.  ``verify`` is offline:
it checks a later stored GRANDPA export, then runs the Rust Frontier receipt
qualifier and requires the exact vault/inbox events implied by the canonical
child/aggregate public values (or the recorded deposit).  Neither command
signs, estimates, or broadcasts a transaction.
"""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

import rlp
from eth_utils import keccak

from native_settlement import Chain, artifact, call_data, load_artifact, raw, require
from public_values import decode_aggregate, decode_transition
from verify_finalized_payout import ancestor, block, frontier, manifest, rpc_proof, write_new

ROOT = Path(__file__).resolve().parents[2]
GENESIS = "0x3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650"
RECEIPTS_KEY = "0x2013754dd003840aea66b349f8241e25b1ef0b108928f2a3c149728bbd19fb48"
PENDING_KEY = "0x9e94fc9ecf3c8d51c7baba39080fb4338173bba2dfa293825291136ab47d7365"
CODE_KEY = "0x3a636f6465"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def hx(value):
    return "0x" + value.hex()


def topic(signature):
    return hx(keccak(text=signature))


def word(value):
    return hx(int(value).to_bytes(32, "big"))


def bytes32(value):
    return hx(raw(value))


def event(address, signature, topics, data):
    return {"address": address.lower(), "topics": [topic(signature), *topics], "data": hx(data)}


def normalized_log(value):
    return {"address": value["address"].lower(), "topics": [x.lower() for x in value["topics"]], "data": value["data"].lower()}


def legacy_signed_transaction(signed):
    require(signed and signed[0] >= 0xc0, "only legacy signed transactions are supported")
    fields = rlp.decode(signed, strict=True)
    require(isinstance(fields, list) and len(fields) == 9 and all(isinstance(field, bytes) for field in fields),
            "bad legacy signed transaction field count")
    return {"nonce": int.from_bytes(fields[0], "big"), "gas_price": int.from_bytes(fields[1], "big"),
            "gas": int.from_bytes(fields[2], "big"), "to": hx(fields[3]), "value": int.from_bytes(fields[4], "big"),
            "data": hx(fields[5]), "v": int.from_bytes(fields[6], "big"), "r": int.from_bytes(fields[7], "big"),
            "s": int.from_bytes(fields[8], "big")}


def submitted_intent(receipt_path, tx, expected, target):
    path = receipt_path.with_suffix(".submitted.json")
    require(path.is_file(), f"missing signed transaction journal: {path}")
    value = json.loads(path.read_text())
    signed = raw(value.get("signed_raw", ""))
    signed_hash = hx(keccak(signed))
    decoded = legacy_signed_transaction(signed)
    require(signed_hash.lower() == tx["hash"].lower(), "signed journal hash mismatch")
    require(value.get("transaction", "").lower() == signed_hash.lower(), "journal transaction mismatch")
    require(decoded["to"].lower() == target.lower() and decoded["data"].lower() == expected["calldata"].lower(), "signed transaction intent mismatch")
    require(decoded["value"] == expected.get("value", 0), "signed transaction value mismatch")
    require(value.get("input_sha256") == hashlib.sha256(raw(decoded["data"])).hexdigest(), "journal input hash mismatch")
    require(tx.get("to", "").lower() == decoded["to"].lower() and tx.get("input", tx.get("data")).lower() == decoded["data"].lower() and int(tx.get("value", "0"), 16) == decoded["value"], "RPC transaction differs from signed raw transaction")
    return {"path": str(path.resolve()), "sha256": sha(path), "transaction": value["transaction"], "input_sha256": value["input_sha256"], "signed_raw_sha256": hashlib.sha256(signed).hexdigest()}


def child_files(paths):
    result = []
    for directory in paths:
        public = directory / "public-values.bin"
        envelope = directory / "envelope.bcs"
        require(public.is_file() and envelope.is_file(), f"missing canonical child capture: {directory}")
        result.append((directory, public, envelope, decode_transition(public.read_bytes())))
    return result


def expected_submit(deployment, aggregate_dir, children):
    aggregate_path = aggregate_dir / "public-values.bin"
    proof_path = aggregate_dir / "solidity-proof.bin"
    require(aggregate_path.is_file() and proof_path.is_file(), "missing aggregate artifacts")
    aggregate = decode_aggregate(aggregate_path.read_bytes())
    transitions = [item[3] for item in children]
    require(aggregate["childCount"] == len(transitions) and transitions, "aggregate child count mismatch")
    require(aggregate["successor"] == "0x" + hashlib.sha256(children[-1][1].read_bytes()).hexdigest(), "aggregate successor mismatch")
    require(aggregate["firstHeight"] == transitions[0]["height"] and aggregate["lastHeight"] == transitions[-1]["height"], "aggregate height range mismatch")
    for index, child in enumerate(transitions):
        require(child["height"] == aggregate["firstHeight"] + index, "noncontiguous child heights")
        if index:
            require(child["predecessor"] == "0x" + hashlib.sha256(children[index - 1][1].read_bytes()).hexdigest(), "child predecessor mismatch")
    vault = load_artifact(artifact("AggregateNativeJmtVaultV3"))
    calldata = call_data(vault, "submitAggregateV3", [transitions, [item[2].read_bytes() for item in children], proof_path.read_bytes()])
    logs = []
    for _, public, _, child in children:
        logs.append(event(deployment["vault"], "HeadAccepted(uint64,bytes32,bytes32)", [word(child["height"]), "0x" + hashlib.sha256(public.read_bytes()).hexdigest()], raw(child["daCommitment"])))
    if transitions[0]["height"] == 1:
        first = transitions[0]
        logs.append(event(deployment["vault"], "Initialized(uint64,bytes32,bytes32,uint64)", [word(first["height"]), bytes32(aggregate["successor"])], raw(first["postRoot"]) + int(first["postVersion"]).to_bytes(32, "big")))
    logs.append(event(deployment["vault"], "AggregateAccepted(uint64,uint64,bytes32,uint64,bytes32)", [word(aggregate["firstHeight"]), word(aggregate["lastHeight"]), aggregate["successor"]], int(aggregate["childCount"]).to_bytes(32, "big") + hashlib.sha256(aggregate_path.read_bytes()).digest()))
    return {"kind": "submission", "calldata": hx(calldata), "expected_logs": logs, "aggregate": {"path": str(aggregate_dir.resolve()), "public_values_sha256": sha(aggregate_path), "proof_sha256": sha(proof_path)}, "children": [{"path": str(item[0].resolve()), "public_values_sha256": sha(item[1]), "envelope_sha256": sha(item[2]), "height": item[3]["height"], "digest": "0x" + hashlib.sha256(item[1].read_bytes()).hexdigest()} for item in children]}


def expected_deposit(deployment, record_path):
    require(deployment.get("inbox") and deployment.get("instance"), "deployment lacks inbox/instance pins")
    record = json.loads(record_path.read_text())
    require(set(record) == {"receiver", "refund", "index", "amount"}, "unexpected deposit record schema")
    receiver, refund = bytes(record["receiver"]), bytes(record["refund"])
    require(len(receiver) == len(refund) == 32 and all(isinstance(record[x], int) and record[x] >= 0 for x in ("index", "amount")), "bad deposit record")
    inbox = load_artifact(artifact("NativePublicationInboxV3"))
    calldata = call_data(inbox, "append", [hx(receiver)])
    require(record["index"] == 0, "this bounded verifier only accepts the canonical first deposit")
    digest = hashlib.sha256(
        b"ranvier/tao-deposit/v1\0" + raw(deployment["instance"]) + bytes(32)
        + record["index"].to_bytes(8, "big") + receiver + refund + record["amount"].to_bytes(8, "big")
    ).digest()
    return {"kind": "deposit", "calldata": hx(calldata), "value": record["amount"] * 10**9, "expected_logs": [event(deployment["inbox"], "Deposit(uint64,bytes32,bytes32,uint64,bytes32)", [word(record["index"]), hx(receiver), hx(refund)], int(record["amount"]).to_bytes(32, "big") + digest)], "record": {"path": str(record_path.resolve()), "sha256": sha(record_path), **record}}


def intent(args, deployment):
    if args.kind == "deposit":
        return expected_deposit(deployment, args.record)
    return expected_submit(deployment, args.aggregate, child_files(args.children))


def reconstructed_expected(meta, deployment):
    stored = meta.get("expected")
    require(isinstance(stored, dict), "missing recorded expected intent")
    if meta["kind"] == "deposit":
        record = Path(stored.get("record", {}).get("path", ""))
        rebuilt = expected_deposit(deployment, record)
    else:
        aggregate = Path(stored.get("aggregate", {}).get("path", ""))
        children = [Path(item.get("path", "")) for item in stored.get("children", [])]
        rebuilt = expected_submit(deployment, aggregate, child_files(children))
    require(rebuilt == stored, "recorded expected intent differs from source artifacts")
    return rebuilt


def capture(args):
    require(not args.out.exists(), "output directory exists")
    deployment = json.loads(args.deployment.read_text())
    receipt = json.loads(args.receipt.read_text())
    expected = intent(args, deployment)
    chain = Chain(args.chain)
    node = chain.node
    tx_hash = receipt.get("transactionHash")
    require(isinstance(tx_hash, str) and node.rpc("eth_getTransactionReceipt", tx_hash) == receipt, "receipt is not checked-chain receipt")
    tx = node.rpc("eth_getTransactionByHash", tx_hash)
    require(tx and int(receipt.get("status", "0"), 16) == 1, "missing or unsuccessful transaction")
    target = deployment["inbox"] if args.kind == "deposit" else deployment["vault"]
    require(tx.get("to", "").lower() == target.lower() == receipt.get("to", "").lower(), "receipt target mismatch")
    require(tx.get("input", tx.get("data")).lower() == expected["calldata"].lower(), "transaction calldata differs from canonical expected intent")
    require(int(tx.get("value", "0"), 16) == expected.get("value", 0), "transaction value differs from expected intent")
    journal = submitted_intent(args.receipt, tx, expected, target)
    journal_source = json.loads(Path(journal["path"]).read_text())
    require(Path(journal_source.get("chain", "")).resolve() == args.chain.resolve(), "journal chain mismatch")
    expected_logs = [normalized_log(value) for value in expected["expected_logs"]]
    observed_logs = [normalized_log(value) for value in receipt["logs"] if value["address"].lower() == target.lower()]
    require(observed_logs == expected_logs, "checked-chain target event logs differ from canonical intent")
    height = int(receipt["blockNumber"], 16)
    post_hash, post_block, post_scale = block(node, height)
    parent_hash = post_block["header"]["parentHash"]
    parent_check, parent_block, _ = block(node, height - 1)
    require(parent_hash.lower() == parent_check.lower(), "parent hash mismatch")
    evm_hash, hashes = frontier(post_block["header"])
    require(evm_hash.lower() == receipt["blockHash"].lower() and hashes == [tx_hash], "Frontier receipt transaction mismatch")
    require(int(receipt["transactionIndex"], 16) == 0 and len(post_block["extrinsics"]) == 3, "unsupported transaction block shape")
    args.out.mkdir(parents=True)
    write_new(args.out / "receipt.json", receipt)
    write_new(args.out / "transaction.json", tx)
    write_new(args.out / "post-block.json", {"hash": post_hash, "result": {"block": post_block}})
    write_new(args.out / "parent-block.json", {"hash": parent_hash, "result": {"block": parent_block}})
    proofs = {}
    for stage, block_hash in (("parent", parent_hash), ("post", post_hash)):
        for name, key in (("runtime", CODE_KEY), ("pending", PENDING_KEY), ("receipts", RECEIPTS_KEY)):
            if name == "receipts" and stage == "parent":
                continue
            row = rpc_proof(node, key, block_hash)
            filename = f"{stage}-{name}.json"
            write_new(args.out / filename, row)
            proofs[filename] = {"key": key, "sha256": sha(args.out / filename)}
    meta = {"scope": "raw read-only #326 receipt capture; finality is not yet verified", "kind": args.kind, "chain": str(args.chain.resolve()), "deployment": str(args.deployment.resolve()), "deployment_sha256": sha(args.deployment), "receipt_source": str(args.receipt.resolve()), "receipt_source_sha256": sha(args.receipt), "transaction_hash": tx_hash, "block_hash": post_hash, "block_number": height, "parent_hash": parent_hash, "ethereum_block_hash": receipt["blockHash"], "header_scale": hx(post_scale), "extrinsic_index": 2, "expected": expected, "journal": journal, "proofs": proofs}
    write_new(args.out / "capture.json", meta)
    manifest(args.out)
    print(json.dumps({"outcome": "CAPTURED", "kind": args.kind, "output": str(args.out), "block": height, "transaction": tx_hash}))


def checked_manifest(directory):
    values = json.loads((directory / "sha256.json").read_text())
    require(isinstance(values, dict) and "capture.json" in values, "bad capture manifest")
    for name, digest in values.items():
        require(Path(name).name == name and sha(directory / name) == digest, f"capture file changed: {name}")


def receipt_input(meta, capture, finality):
    post = json.loads((capture / "post-block.json").read_text())["result"]["block"]
    return {"export": str((finality / "export.bin").resolve()), "finalized_hash": json.loads((finality / "capture.json").read_text())["finalized_head"], "block_hash": meta["block_hash"], "header_scale": meta["header_scale"], "extrinsic_index": meta["extrinsic_index"], "extrinsic_scale": post["extrinsics"][2], "transaction_hash": meta["transaction_hash"], "allowed_transaction_hashes": [meta["transaction_hash"]], "receipt_proof": json.loads((capture / "post-receipts.json").read_text())["result"], "parent_code_proof": json.loads((capture / "parent-runtime.json").read_text())["result"], "target_code_proof": json.loads((capture / "post-runtime.json").read_text())["result"], "parent_pending_proof": json.loads((capture / "parent-pending.json").read_text())["result"], "target_pending_proof": json.loads((capture / "post-pending.json").read_text())["result"]}


def verify(args):
    require(not args.out.exists(), "output directory exists")
    capture = args.capture.resolve(); finality = args.finality_capture.resolve()
    checked_manifest(capture); checked_manifest(finality)
    meta = json.loads((capture / "capture.json").read_text())
    finality_meta = json.loads((finality / "capture.json").read_text())
    require(finality_meta.get("genesis") == GENESIS, "wrong GRANDPA genesis")
    deployment = Path(meta["deployment"])
    require(sha(deployment) == meta["deployment_sha256"], "deployment changed since capture")
    deployment_data = json.loads(deployment.read_text())
    expected = reconstructed_expected(meta, deployment_data)
    receipt_source = Path(meta["receipt_source"])
    require(sha(receipt_source) == meta["receipt_source_sha256"], "receipt source changed since capture")
    captured_receipt = json.loads((capture / "receipt.json").read_text())
    require(json.loads(receipt_source.read_text()) == captured_receipt, "captured receipt differs from source receipt")
    captured_tx = json.loads((capture / "transaction.json").read_text())
    require(captured_receipt.get("transactionHash", "").lower() == meta["transaction_hash"].lower() == captured_tx.get("hash", "").lower(), "captured transaction identity mismatch")
    target = deployment_data["inbox" if meta["kind"] == "deposit" else "vault"]
    require(submitted_intent(receipt_source, captured_tx, expected, target) == meta["journal"], "recorded signed journal binding mismatch")
    journal = Path(meta["journal"]["path"])
    require(sha(journal) == meta["journal"]["sha256"], "signed journal changed since capture")
    export, head = finality / "export.bin", finality_meta["finalized_head"]
    try:
        parent = ancestor(args.finality, export, head, meta["parent_hash"])
        post = ancestor(args.finality, export, head, meta["block_hash"])
    except subprocess.CalledProcessError as exc:
        raise ValueError("stored GRANDPA export does not cover this receipt yet") from exc
    require(parent["block_number"] + 1 == post["block_number"] == meta["block_number"], "receipt blocks not finalized consecutively")
    args.out.mkdir(parents=True)
    input_path = args.out / "receipt-input.json"
    write_new(input_path, receipt_input(meta, capture, finality))
    receipt = json.loads(subprocess.check_output([str(args.frontier_receipt), str(input_path)], text=True))
    require(receipt["status"] == 1 and receipt["transaction_hash"].lower() == meta["transaction_hash"].lower() and receipt["block_hash"].lower() == meta["block_hash"].lower(), "authenticated receipt identity mismatch")
    expected = [normalized_log(value) for value in expected["expected_logs"]]
    target = target.lower()
    observed = [normalized_log(value) for value in receipt["logs"] if value["address"].lower() == target]
    require(observed == expected, "authenticated target event logs differ from canonical intent")
    result = {"outcome": "PASS", "scope": "offline GRANDPA-finalized Frontier receipt and canonical #326 event intent", "kind": meta["kind"], "finalized_head": head, "finalized_number": finality_meta["finalized_number"], "parent": parent, "post": post, "receipt": receipt, "expected_logs": expected, "journal": meta["journal"]}
    write_new(args.out / "verification.json", result)
    manifest(args.out)
    print(json.dumps(result, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    cap = commands.add_parser("capture"); cap.set_defaults(action=capture)
    cap.add_argument("kind", choices=("bind", "aggregate", "deposit")); cap.add_argument("chain", type=Path); cap.add_argument("deployment", type=Path); cap.add_argument("receipt", type=Path); cap.add_argument("--aggregate", type=Path); cap.add_argument("--children", type=Path, nargs="*"); cap.add_argument("--record", type=Path); cap.add_argument("--out", type=Path, required=True)
    check = commands.add_parser("verify"); check.set_defaults(action=verify)
    check.add_argument("capture", type=Path); check.add_argument("finality_capture", type=Path); check.add_argument("--finality", type=Path, required=True); check.add_argument("--frontier-receipt", type=Path, required=True); check.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "capture":
        if args.kind == "deposit": require(args.record is not None and args.aggregate is None and not args.children, "deposit requires --record only")
        else: require(args.aggregate is not None and args.children and args.record is None, "submission requires --aggregate and --children")
    args.action(args)


if __name__ == "__main__":
    main()
