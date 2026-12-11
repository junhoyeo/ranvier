# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Capture and verify one finalized AggregateNativeJmtVaultV3 payout.

All chain interaction is read-only.  ``capture`` records a successful claim's
parent/post-state proofs and Frontier receipt inputs from the checked native
chain.  Later, after a stored GRANDPA justification covers the claim,
``verify`` authenticates finality, receipt execution, state proofs, balances,
nullifiers, packed counters, and the native reserve equation offline.

The caller must preserve the same live chain through capture and finality
export.  The tool never signs, submits, estimates, or broadcasts a transaction.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import xxhash
from eth_abi import decode
from eth_utils import keccak

from native_settlement import Chain, artifact, call_data, load_artifact, raw, require

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "qualification/subtensor-grandpa-finality"))
import capture_grandpa

SYSTEM_ACCOUNT = ("System", "Account")
EVM_STORAGES = ("EVM", "AccountStorages")
EVM_CODES = ("EVM", "AccountCodes")
RECEIPTS_KEY = "0x2013754dd003840aea66b349f8241e25b1ef0b108928f2a3c149728bbd19fb48"
PENDING_KEY = "0x9e94fc9ecf3c8d51c7baba39080fb4338173bba2dfa293825291136ab47d7365"
CODE_KEY = "0x3a636f6465"
# Proven by `forge inspect AggregateNativeJmtVaultV3 storage-layout`; capture
# persists that exact command output and its hash beside the raw evidence.
SLOT = {"state": 12, "frozen_tail": 15, "paid_escape": 18, "paid_claim": 19,
        "spent_position": 22, "spent_intent": 23}
EVENT = "OutboxPaid(uint64,uint64,bytes32,uint8,bytes32,uint64)"


def write_new(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def write_bytes_new(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def hx(value):
    return "0x" + value.hex()


def twox128(name):
    return b"".join(xxhash.xxh64(name.encode(), seed=i).intdigest().to_bytes(8, "little") for i in range(2))


def system_account_key(account):
    account = raw(account)
    require(len(account) == 32, "AccountId32 required")
    return hx(twox128(SYSTEM_ACCOUNT[0]) + twox128(SYSTEM_ACCOUNT[1]) + hashlib.blake2b(account, digest_size=16).digest() + account)


def alias_key(address):
    address = raw(address)
    require(len(address) == 20, "bad EVM address")
    return hx(twox128("HashedAccounts") + twox128("EvmAliases")
              + hashlib.blake2b(address, digest_size=16).digest() + address)


def evm_storage_key(address, slot):
    address = raw(address)
    require(len(address) == 20 and 0 <= slot < 2**256, "bad EVM storage location")
    word = slot.to_bytes(32, "big")
    return hx(twox128(EVM_STORAGES[0]) + twox128(EVM_STORAGES[1])
              + hashlib.blake2b(address, digest_size=16).digest() + address
              + hashlib.blake2b(word, digest_size=16).digest() + word)


def evm_code_key(address):
    address = raw(address)
    require(len(address) == 20, "bad EVM address")
    return hx(twox128(EVM_CODES[0]) + twox128(EVM_CODES[1]) + hashlib.blake2b(address, digest_size=16).digest() + address)


def position_slot(height, index):
    inner = keccak(height.to_bytes(32, "big") + SLOT["spent_position"].to_bytes(32, "big"))
    return int.from_bytes(keccak(index.to_bytes(32, "big") + inner), "big")


def intent_slot(intent):
    return int.from_bytes(keccak(raw(intent) + SLOT["spent_intent"].to_bytes(32, "big")), "big")


def inbox_total_slot(index):
    """NativePublicationInboxV3.records[index].total; Prefix is three slots."""
    return (int.from_bytes(keccak(bytes(32)), "big") + 3 * index + 1) % 2**256


def compact(data, offset):
    require(offset < len(data), "truncated compact")
    mode = data[offset] & 3
    size = (1, 2, 4)[mode] if mode < 3 else (data[offset] >> 2) + 5
    value = data[offset:offset + size]
    require(len(value) == size, "truncated compact")
    return (int.from_bytes(value, "little") >> 2 if mode < 3 else int.from_bytes(value[1:], "little"), offset + size)


def frontier(header):
    found = None
    for encoded in header["digest"]["logs"]:
        blob = raw(encoded)
        require(blob, "empty digest item")
        tag, off = blob[0], 1
        engine = None
        if tag != 0:
            require(len(blob) >= 5, "short digest engine")
            engine, off = blob[1:5], 5
        size, off = compact(blob, off)
        require(off + size == len(blob), "bad digest item length")
        payload = blob[off:]
        if tag == 6 and engine == b"fron":
            raise ValueError("Frontier pre-log unsupported")
        if tag != 4 or engine != b"fron":
            continue
        require(found is None and len(payload) >= 34 and payload[0] == 1, "bad Frontier post log")
        evm = hx(payload[1:33])
        count, off = compact(payload, 33)
        require(len(payload) - off == 32 * count, "bad Frontier transaction list")
        found = (evm, [hx(payload[x:x + 32]) for x in range(off, len(payload), 32)])
    require(found is not None, "missing Frontier post log")
    return found


def rpc_proof(node, key, block_hash):
    row = node.raw_rpc("state_getReadProof", [key], block_hash)
    require(row.get("result", {}).get("at") == block_hash, "storage proof block mismatch")
    return {"key": key, **row}


def block(node, number):
    block_hash = node.rpc("chain_getBlockHash", number)
    result = node.rpc("chain_getBlock", block_hash)
    signed = result["block"]
    scale = capture_grandpa.scale_header(signed["header"])
    require(hx(hashlib.blake2b(scale, digest_size=32).digest()).lower() == block_hash.lower(), "header hash mismatch")
    return block_hash, signed, scale


def eth_call_at(node, address, payload, block_number):
    result = node.rpc("eth_call", {"to": address, "data": hx(payload)}, hex(block_number))
    return result


def contract_call_at(node, address, abi, name, values, block_number):
    payload = call_data(abi, name, values)
    outputs = next(x["outputs"] for x in abi["abi"] if x.get("type") == "function" and x["name"] == name)
    from native_settlement import abi_type
    return decode([abi_type(item) for item in outputs], raw(eth_call_at(node, address, payload, block_number)))


def compact_scale_prefix(value, name):
    require(value, f"missing compact SCALE value: {name}")
    mode = value[0] & 3
    size = (1, 2, 4)[mode] if mode < 3 else (value[0] >> 2) + 5
    require(len(value) >= size, f"truncated compact SCALE value: {name}")
    return (int.from_bytes(value[:size], "little") >> 2 if mode < 3 else int.from_bytes(value[1:size], "little"), size)


def account_code(value):
    require(value is not None, "missing vault AccountCodes value")
    size, prefix = compact_scale_prefix(value, "AccountCodes")
    require(prefix + size == len(value), "bad AccountCodes SCALE Vec")
    return value[prefix:]


def expected_layout():
    return {
        "initialized": (12, 0), "escaped": (12, 1), "frozenInboxTail": (15, 0),
        "paidEscapes": (18, 0), "paidUnconsumedRefunds": (18, 16),
        "paidWithdrawals": (19, 0), "paidIssuedRefunds": (19, 16),
        "spentPosition": (22, 0), "spentIntent": (23, 0),
    }


def store_layout(destination):
    command = ["forge", "inspect", "AggregateNativeJmtVaultV3", "storage-layout", "--json"]
    # Inspect may recompile with extra output selection and rewrite artifact
    # JSON (including source maps). Keep the deployment-pinned files untouched.
    with tempfile.TemporaryDirectory(prefix="payout-storage-layout-") as temp:
        env = {**os.environ, "FOUNDRY_OUT": str(Path(temp) / "out"),
               "FOUNDRY_CACHE_PATH": str(Path(temp) / "cache"), "FOUNDRY_OFFLINE": "true"}
        output = subprocess.check_output(command, cwd=ROOT / "contracts/v3-settlement", text=True, env=env)
    rows = {row["label"]: (int(row["slot"]), row["offset"]) for row in json.loads(output)["storage"]}
    require(all(rows.get(label) == value for label, value in expected_layout().items()), "unexpected compiler storage layout")
    path = destination / "forge-storage-layout.json"
    write_bytes_new(path, output.encode())
    return {"command": command, "path": path.name, "sha256": sha(path)}


def compiler_immutable_ranges(vault):
    """Resolve immutable AST identities from a fresh compiler AST, not values."""
    with tempfile.TemporaryDirectory(prefix="verify-finalized-payout-") as temp:
        root = Path(temp)
        out, cache, build = root / "out", root / "cache", root / "build"
        subprocess.check_call(
            ["forge", "build", "--offline", "--ast", "--out", str(out), "--cache-path", str(cache),
             "--build-info", "--build-info-path", str(build)],
            cwd=ROOT / "contracts/v3-settlement", stdout=subprocess.DEVNULL,
        )
        compiled = out / "AggregateNativeJmtVaultV3.sol/AggregateNativeJmtVaultV3.json"
        require(compiled.is_file(), "fresh compiler artifact missing")
        compiled_artifact = json.loads(compiled.read_text())
        require(
            compiled_artifact.get("deployedBytecode", {}).get("object") == vault["deployedBytecode"]["object"]
            and compiled_artifact.get("deployedBytecode", {}).get("immutableReferences") == vault["deployedBytecode"]["immutableReferences"],
            "compiler deployed-bytecode identity mismatch",
        )
        ast_files = list(build.glob("*.json"))
        require(len(ast_files) == 1, "unexpected compiler AST inventory")
        ast = json.loads(ast_files[0].read_text())
    found = []
    def walk(value):
        if isinstance(value, dict):
            if (value.get("nodeType") == "VariableDeclaration" and value.get("name") in {"ED_RESERVE", "INBOX"}
                    and value.get("mutability") == "immutable" and value.get("stateVariable") is True):
                found.append((value["name"], str(value["id"])))
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
    walk(ast)
    refs = vault["deployedBytecode"]["immutableReferences"]
    found = [(name, ast_id) for name, ast_id in found if ast_id in refs]
    require(sorted(name for name, _ in found) == ["ED_RESERVE", "INBOX"], "compiler immutable identity mismatch")
    groups = {name: [(item["start"], item["length"]) for item in refs.get(ast_id, [])] for name, ast_id in found}
    require(all(groups[name] and all(length == 32 for _, length in groups[name]) for name in groups), "immutable references unavailable")
    all_ranges = [(item["start"], item["length"]) for items in refs.values() for item in items]
    return all_ranges, groups


def captured_prefix_count(meta):
    """Return the contiguous records-prefix count advertised by capture keys."""
    keys = meta.get("keys")
    require(isinstance(keys, dict), "capture keys must be an object")
    indices = []
    for name in keys:
        if name.startswith("inbox_total_"):
            suffix = name.removeprefix("inbox_total_")
            require(suffix.isdecimal(), "malformed captured inbox prefix key")
            indices.append(int(suffix))
    require(indices and min(indices) == 0 and max(indices) == len(indices) - 1,
            "captured inbox prefix inventory is not contiguous")
    return len(indices) - 1


def checked_dynamic_keys(deployment, leaf, meta, record_length):
    require(record_length >= 1, "inbox missing sentinel prefix")
    count = record_length - 1
    # Do not let an authenticated but hostile word induce an unbounded local
    # allocation: dynamic keys may only cover the finite captured inventory.
    require(captured_prefix_count(meta) == count, "authenticated inbox length exceeds captured prefix inventory")
    keys = expected_keys(deployment, leaf, count)
    require(meta.get("keys") == keys, "capture full key binding mismatch")
    return keys


def expected_keys(deployment, leaf, count=None):
    native_vault = hx(hashlib.blake2b(b"evm:" + raw(deployment["vault"]), digest_size=32).digest())
    keys = {
        "vault_account": system_account_key(native_vault), "beneficiary_account": system_account_key(leaf["beneficiary"]),
        "vault_code": evm_code_key(deployment["vault"]), "vault_alias": alias_key(deployment["vault"]),
        "state": evm_storage_key(deployment["vault"], SLOT["state"]),
        "frozen_tail": evm_storage_key(deployment["vault"], SLOT["frozen_tail"]),
        "paid_escape": evm_storage_key(deployment["vault"], SLOT["paid_escape"]),
        "paid_claim": evm_storage_key(deployment["vault"], SLOT["paid_claim"]),
        "spent_position": evm_storage_key(deployment["vault"], position_slot(leaf["height"], leaf["index"])),
        "spent_intent": evm_storage_key(deployment["vault"], intent_slot(leaf["intent"])),
        "inbox_length": evm_storage_key(deployment["inbox"], 0),
        "receipts": RECEIPTS_KEY, "runtime": CODE_KEY, "pending": PENDING_KEY,
    }
    if count is not None:
        require(isinstance(count, int) and 0 <= count <= 2**64 - 1, "bad authenticated inbox count")
        for index in range(count + 1):
            keys[f"inbox_total_{index}"] = evm_storage_key(deployment["inbox"], inbox_total_slot(index))
    return keys


def checked_layout(capture, meta):
    layout = meta.get("layout", {})
    require(layout.get("command") == ["forge", "inspect", "AggregateNativeJmtVaultV3", "storage-layout", "--json"], "unexpected captured layout command")
    require(layout.get("path") == "forge-storage-layout.json", "unexpected captured layout path")
    path = capture / layout["path"]
    require(sha(path) == layout.get("sha256"), "captured layout hash mismatch")
    rows = {row["label"]: (int(row["slot"]), row["offset"]) for row in json.loads(path.read_text())["storage"]}
    require(all(rows.get(label) == value for label, value in expected_layout().items()), "captured compiler layout mismatch")


def normalized_leaf(leaf):
    require(isinstance(leaf, dict), "outbox leaf must be an object")
    result = dict(leaf)
    for field, size in (("instance", 32), ("intent", 32), ("beneficiary", 32)):
        require(isinstance(result.get(field), str) and len(raw(result[field])) == size, f"bad outbox {field}")
        result[field] = hx(raw(result[field]))
    require(result.get("kind") in (0, 1), "bad outbox kind")
    for field in ("epoch", "height", "index", "amount"):
        require(isinstance(result.get(field), int) and 0 <= result[field] < 2**64, f"bad outbox {field}")
    return result


def code_matches_template(live, artifact, ranges):
    template = raw(artifact["deployedBytecode"]["object"])
    require(len(live) == len(template), "vault runtime code length mismatch")
    mutable = bytearray(live)
    expected = bytearray(template)
    for start, length in ranges:
        require(0 <= start and start + length <= len(live), "bad immutable range")
        mutable[start:start + length] = b"\0" * length
        expected[start:start + length] = b"\0" * length
    return mutable == expected


def manifest(directory):
    entries = {p.name: sha(p) for p in sorted(directory.iterdir()) if p.is_file() and p.name != "sha256.json"}
    write_new(directory / "sha256.json", entries)


def capture(args):
    require(not args.out.exists(), "output directory exists")
    receipt = json.loads(args.claim_receipt.read_text())
    deployment = json.loads(args.deployment.read_text())
    leaves = json.loads(args.outbox.read_text())
    require(isinstance(leaves, list) and len(leaves) == 1, "one-leaf outbox required")
    leaf = normalized_leaf(leaves[0])
    chain = Chain(args.chain)
    node = chain.node
    vault = load_artifact(artifact("AggregateNativeJmtVaultV3"))
    require(sha(artifact("AggregateNativeJmtVaultV3")) == deployment["vault_artifact_sha256"], "vault artifact mismatch")
    inbox = load_artifact(artifact("NativePublicationInboxV3"))
    tx_hash = receipt.get("transactionHash")
    require(isinstance(tx_hash, str) and node.rpc("eth_getTransactionReceipt", tx_hash) == receipt, "receipt is not checked-chain receipt")
    require(receipt.get("to", "").lower() == deployment["vault"].lower() and int(receipt.get("status", "0"), 16) == 1, "not a successful vault receipt")
    payload = call_data(vault, "claimOutbox", [leaf, []])
    tx = node.rpc("eth_getTransactionByHash", tx_hash)
    require(tx and tx.get("to", "").lower() == deployment["vault"].lower(), "claim transaction target mismatch")
    require(tx.get("input", tx.get("data")) == hx(payload), "claim transaction calldata mismatch")
    height = int(receipt["blockNumber"], 16)
    post_hash, post_block, post_scale = block(node, height)
    parent_hash = post_block["header"]["parentHash"]
    parent_number = height - 1
    expected_parent, parent_block, parent_scale = block(node, parent_number)
    require(parent_hash.lower() == expected_parent.lower(), "claim parent mismatch")
    evm_hash, txs = frontier(post_block["header"])
    require(evm_hash.lower() == receipt["blockHash"].lower() and txs == [tx_hash], "Frontier mapping mismatch")
    require(int(receipt["transactionIndex"], 16) == 0 and len(post_block["extrinsics"]) == 3, "unsupported claim block shape")
    beneficiary = "0x" + leaf["beneficiary"].removeprefix("0x")
    native_vault = hx(hashlib.blake2b(b"evm:" + raw(deployment["vault"]), digest_size=32).digest())
    require(deployment.get("native_vault_account") == native_vault, "native vault deployment binding mismatch")
    # Only raw observations select prefix proofs. The offline verifier uses the
    # authenticated words and rejects a selection that disagrees with them.
    escaped = contract_call_at(node, deployment["vault"], vault, "escaped", [], height)[0]
    frozen_tail = contract_call_at(node, deployment["vault"], vault, "frozenInboxTail", [], height)[0]
    count = contract_call_at(node, deployment["inbox"], inbox, "count", [], height)[0]
    ed_reserve = contract_call_at(node, deployment["vault"], vault, "ED_RESERVE", [], height)[0]
    require(contract_call_at(node, deployment["vault"], vault, "INBOX", [], height)[0].lower() == deployment["inbox"].lower(), "vault inbox mismatch")
    require(ed_reserve > 0, "invalid ED reserve")
    principal_index = frozen_tail if escaped else count
    require(0 <= principal_index <= count <= args.max_prefixes, "inbox prefix capture limit")
    args.out.mkdir(parents=True)
    layout = store_layout(args.out)
    write_new(args.out / "receipt.json", receipt)
    write_new(args.out / "transaction.json", tx)
    write_new(args.out / "post-block.json", {"hash": post_hash, "result": {"block": post_block}})
    write_new(args.out / "parent-block.json", {"hash": parent_hash, "result": {"block": parent_block}})
    keys = expected_keys(deployment, leaf, count)
    stages = {"parent": parent_hash, "post": post_hash}
    proof_files = {}
    for stage, block_hash in stages.items():
        for name, key in keys.items():
            # Receipt data only exists at the post state; parent receipt/pending
            # and post runtime/pending are needed by the Frontier verifier.
            if name == "receipts" and stage == "parent":
                continue
            row = rpc_proof(node, key, block_hash)
            filename = f"{stage}-{name}.json"
            write_new(args.out / filename, row)
            proof_files[filename] = {"key": key, "sha256": sha(args.out / filename)}
    capture_meta = {
        "scope": "raw read-only payout capture; finality and membership not yet verified",
        "chain": str(args.chain.resolve()), "deployment": str(args.deployment.resolve()),
        "deployment_sha256": sha(args.deployment), "outbox": str(args.outbox.resolve()), "outbox_sha256": sha(args.outbox),
        "claim_receipt": str(args.claim_receipt.resolve()), "claim_receipt_sha256": sha(args.claim_receipt),
        "transaction_hash": tx_hash, "claim_block": post_hash, "claim_number": height, "parent_block": parent_hash,
        "ethereum_block": receipt["blockHash"], "extrinsic_index": 2, "header_scale": hx(post_scale),
        "leaf": leaf, "native_vault_account": native_vault, "beneficiary": beneficiary,
        "raw_prefix_selection": {"escaped": escaped, "frozen_tail": frozen_tail, "count": count, "principal_index": principal_index},
        "ed_reserve": ed_reserve,
        "keys": keys, "proof_files": proof_files, "layout": layout,
    }
    write_new(args.out / "capture.json", capture_meta)
    manifest(args.out)
    print(json.dumps({"outcome": "CAPTURED", "output": str(args.out), "claim_block": post_hash, "claim_number": height}))


def checked_manifest(directory):
    manifest_data = json.loads((directory / "sha256.json").read_text())
    require(isinstance(manifest_data, dict) and "capture.json" in manifest_data, "bad capture manifest")
    for name, digest in manifest_data.items():
        require(Path(name).name == name and sha(directory / name) == digest, f"capture hash mismatch: {name}")
    return manifest_data


def checked_files(capture):
    checked_manifest(capture)
    return json.loads((capture / "capture.json").read_text())


def read_proof(binary, root, block_hash, key, path):
    row = json.loads(path.read_text())
    require(row.get("key") == key and row.get("result", {}).get("at") == block_hash, f"proof binding mismatch: {path.name}")
    result = json.loads(subprocess.check_output([str(binary), root, block_hash, key, str(path)], text=True))
    require(result["state_root"] == root and result["block_hash"] == block_hash and result["key"] == key, "proof verifier binding mismatch")
    value = result["value"]
    return None if value is None else raw(value)


def ancestor(finality, export, head, block_hash):
    return json.loads(subprocess.check_output([str(finality), "--export", str(export), "--finalized-hash", head, "--ancestor-hash", block_hash], text=True))["ancestor"]


def word(value, name):
    # EVM storage defaults to zero; Substrate may prove that default by absence.
    if value is None:
        return 0
    require(len(value) <= 32, f"oversize EVM word: {name}")
    return int.from_bytes(value, "big")


def account_free(value, name):
    if value is None:
        return 0
    require(len(value) == 56, f"wrong AccountInfo layout: {name}")
    return int.from_bytes(value[16:24], "little")


def claim_log(leaf, vault):
    topic = hx(keccak(text=EVENT))
    return {"address": vault.lower(), "topics": [topic, hx(int(leaf["height"]).to_bytes(32, "big")), hx(int(leaf["index"]).to_bytes(32, "big")), hx(raw(leaf["intent"]))],
            "data": hx(bytes(31) + bytes([leaf["kind"]]) + raw(leaf["beneficiary"]) + int(leaf["amount"]).to_bytes(32, "big"))}


def verify(args):
    require(not args.out.exists(), "output exists")
    capture = args.capture.resolve()
    meta = checked_files(capture)
    deployment_path, outbox_path, receipt_path = (Path(meta[name]) for name in ("deployment", "outbox", "claim_receipt"))
    require(sha(deployment_path) == meta["deployment_sha256"], "deployment changed since capture")
    require(sha(outbox_path) == meta["outbox_sha256"], "outbox changed since capture")
    require(sha(receipt_path) == meta["claim_receipt_sha256"], "claim receipt changed since capture")
    deployment = json.loads(deployment_path.read_text())
    leaves = json.loads(outbox_path.read_text())
    require(isinstance(leaves, list) and len(leaves) == 1, "one-leaf outbox required")
    leaf = normalized_leaf(leaves[0])
    require(meta.get("leaf") == leaf, "capture leaf does not match original outbox")
    native_vault = hx(hashlib.blake2b(b"evm:" + raw(deployment["vault"]), digest_size=32).digest())
    require(deployment.get("native_vault_account") == native_vault and meta.get("native_vault_account") == native_vault, "native vault binding mismatch")
    require(meta.get("beneficiary") == leaf["beneficiary"], "beneficiary binding mismatch")
    require(sha(artifact("AggregateNativeJmtVaultV3")) == deployment["vault_artifact_sha256"], "vault artifact mismatch")
    checked_layout(capture, meta)
    original_receipt = json.loads(receipt_path.read_text())
    require(json.loads((capture / "receipt.json").read_text()) == original_receipt, "captured receipt mismatch")
    require(meta["transaction_hash"] == original_receipt.get("transactionHash"), "transaction hash binding mismatch")
    static_keys = expected_keys(deployment, leaf)
    require(all(meta.get("keys", {}).get(name) == key for name, key in static_keys.items()), "capture static key binding mismatch")
    checked_manifest(args.finality_capture)
    finality_meta = json.loads((args.finality_capture / "capture.json").read_text())
    require(finality_meta["genesis"] == "0x3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650", "wrong finality genesis")
    export = args.finality_capture / "export.bin"
    head = finality_meta["finalized_head"]
    parent = ancestor(args.finality, export, head, meta["parent_block"])
    post = ancestor(args.finality, export, head, meta["claim_block"])
    require(parent["block_number"] + 1 == post["block_number"] == meta["claim_number"], "nonconsecutive claim roots")
    receipt_input = {
        "export": str(export.resolve()), "finalized_hash": head, "block_hash": meta["claim_block"],
        "header_scale": meta["header_scale"], "extrinsic_index": meta["extrinsic_index"],
        "extrinsic_scale": json.loads((capture / "post-block.json").read_text())["result"]["block"]["extrinsics"][2],
        "transaction_hash": meta["transaction_hash"], "allowed_transaction_hashes": [meta["transaction_hash"]],
        "receipt_proof": json.loads((capture / "post-receipts.json").read_text())["result"],
        "parent_code_proof": json.loads((capture / "parent-runtime.json").read_text())["result"],
        "target_code_proof": json.loads((capture / "post-runtime.json").read_text())["result"],
        "parent_pending_proof": json.loads((capture / "parent-pending.json").read_text())["result"],
        "target_pending_proof": json.loads((capture / "post-pending.json").read_text())["result"],
    }
    args.out.mkdir(parents=True)
    write_new(args.out / "receipt-input.json", receipt_input)
    receipt = json.loads(subprocess.check_output([str(args.frontier_receipt), str(args.out / "receipt-input.json")], text=True))
    expected_log = claim_log(leaf, deployment["vault"])
    require(receipt["block_hash"] == meta["claim_block"] and receipt["parent_hash"] == meta["parent_block"]
            and receipt["transaction_hash"] == meta["transaction_hash"] and receipt["status"] == 1, "authenticated receipt identity/status mismatch")
    require(len(receipt["logs"]) == 1 and {**receipt["logs"][0], "address": receipt["logs"][0]["address"].lower(), "topics": [x.lower() for x in receipt["logs"][0]["topics"]]} == expected_log, "authenticated OutboxPaid log mismatch")
    values = {"parent": {}, "post": {}}
    for stage, ancestor_data in (("parent", parent), ("post", post)):
        root, block_hash = ancestor_data["state_root"], ancestor_data["block_hash"]
        for name, key in static_keys.items():
            if name in ("receipts", "runtime", "pending"):
                continue
            values[stage][name] = read_proof(args.membership, root, block_hash, key, capture / f"{stage}-{name}.json")
    record_length = word(values["post"]["inbox_length"], "inbox length")
    dynamic_keys = checked_dynamic_keys(deployment, leaf, meta, record_length)
    for stage, ancestor_data in (("parent", parent), ("post", post)):
        root, block_hash = ancestor_data["state_root"], ancestor_data["block_hash"]
        for name, key in dynamic_keys.items():
            if not name.startswith("inbox_total_"):
                continue
            values[stage][name] = read_proof(args.membership, root, block_hash, key, capture / f"{stage}-{name}.json")
    before, after = values["parent"], values["post"]
    vault_artifact = load_artifact(artifact("AggregateNativeJmtVaultV3"))
    require(sha(artifact("AggregateNativeJmtVaultV3")) == deployment["vault_artifact_sha256"], "vault artifact mismatch")
    require(before["vault_alias"] is None and after["vault_alias"] is None, "vault alias must be absent for hashed EVM account")
    code_before, code_after = account_code(before["vault_code"]), account_code(after["vault_code"])
    ranges, immutable = compiler_immutable_ranges(vault_artifact)
    ed_word = int(meta["ed_reserve"]).to_bytes(32, "big")
    inbox_word = raw(deployment["inbox"]).rjust(32, b"\0")
    require(all(code_after[start:start + length] == ed_word for start, length in immutable["ED_RESERVE"]), "vault ED reserve immutable mismatch")
    require(all(code_after[start:start + length] == inbox_word for start, length in immutable["INBOX"]), "vault inbox immutable mismatch")
    require(code_before == code_after and code_matches_template(code_after, vault_artifact, ranges), "vault runtime code mismatch")
    require(before["spent_position"] is None and before["spent_intent"] is None, "nullifiers were already spent")
    require(word(after["spent_position"], "spent_position") == 1 and word(after["spent_intent"], "spent_intent") == 1, "nullifiers not set")
    vault_before, vault_after = account_free(before["vault_account"], "vault before"), account_free(after["vault_account"], "vault after")
    beneficiary_before = account_free(before["beneficiary_account"], "beneficiary before")
    beneficiary_after = account_free(after["beneficiary_account"], "beneficiary after")
    amount = int(leaf["amount"])
    require(vault_after + amount == vault_before and beneficiary_after == beneficiary_before + amount, "authenticated native balance delta mismatch")
    paid_before = (word(before["paid_escape"], "paid_escape before"), word(before["paid_claim"], "paid_claim before"))
    paid_after = (word(after["paid_escape"], "paid_escape after"), word(after["paid_claim"], "paid_claim after"))
    before_counters = {"paidEscapes": paid_before[0] & (2**128 - 1), "paidUnconsumedRefunds": paid_before[0] >> 128,
                       "paidWithdrawals": paid_before[1] & (2**128 - 1), "paidIssuedRefunds": paid_before[1] >> 128}
    counters = {"paidEscapes": paid_after[0] & (2**128 - 1), "paidUnconsumedRefunds": paid_after[0] >> 128,
                "paidWithdrawals": paid_after[1] & (2**128 - 1), "paidIssuedRefunds": paid_after[1] >> 128}
    expected = dict(before_counters)
    expected["paidWithdrawals" if leaf["kind"] == 0 else "paidIssuedRefunds"] += amount
    require(counters == expected, "packed paid counters mismatch")
    state = word(after["state"], "state")
    escaped = bool((state >> 8) & 0xff)
    tail = word(after["frozen_tail"], "frozen_tail") & (2**64 - 1)
    require(word(after["inbox_length"], "inbox length") == record_length, "inbox length changed during claim")
    count = record_length - 1
    index = tail if escaped else count
    require(index <= count and f"inbox_total_{index}" in after, "principal prefix missing")
    principal = word(after[f"inbox_total_{index}"], "principal") & (2**128 - 1)
    require(word(before["inbox_length"], "inbox length before") == record_length, "claim changed inbox length")
    require(meta["ed_reserve"] > 0, "unbound ED reserve")
    reserve_expected = meta["ed_reserve"] + principal - sum(counters.values())
    require(vault_after == reserve_expected, "authenticated reserve equation mismatch")
    output = {"outcome": "PASS", "scope": "offline finalized claim receipt, state proofs, and native reserve reconciliation",
              "finalized_head": head, "finalized_number": finality_meta["finalized_number"], "claim_block": post,
              "parent_block": parent, "receipt": receipt, "vault_before": vault_before, "vault_after": vault_after,
              "beneficiary_before": beneficiary_before, "beneficiary_after": beneficiary_after, "amount": amount,
              "counters_before": before_counters, "counters_after": counters, "escaped": escaped, "principal_index": index,
              "principal": principal, "ed_reserve": meta["ed_reserve"], "reserve_expected": reserve_expected,
              "capture_sha256": sha(capture / "sha256.json"), "finality_export_sha256": sha(export),
              "membership_binary_sha256": sha(args.membership), "finality_binary_sha256": sha(args.finality),
              "frontier_receipt_binary_sha256": sha(args.frontier_receipt),
              "layout_sha256": meta["layout"]["sha256"]}
    write_new(args.out / "verified-payout.json", output)
    print(json.dumps(output, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    capture_parser = commands.add_parser("capture", help="capture pre/post raw proofs immediately after a claim")
    capture_parser.add_argument("chain", type=Path)
    capture_parser.add_argument("deployment", type=Path)
    capture_parser.add_argument("outbox", type=Path)
    capture_parser.add_argument("claim_receipt", type=Path)
    capture_parser.add_argument("--out", type=Path, required=True)
    capture_parser.add_argument("--max-prefixes", type=int, default=32)
    verify_parser = commands.add_parser("verify", help="verify raw capture after a later GRANDPA export")
    verify_parser.add_argument("capture", type=Path)
    verify_parser.add_argument("finality_capture", type=Path)
    verify_parser.add_argument("--out", type=Path, required=True)
    verify_parser.add_argument("--finality", type=Path, required=True)
    verify_parser.add_argument("--membership", type=Path, required=True)
    verify_parser.add_argument("--frontier-receipt", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "capture":
            capture(args)
        else:
            verify(args)
    except Exception as exc:
        print(f"FAIL: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
