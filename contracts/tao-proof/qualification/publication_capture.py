# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
"""Private development publication capture. No settlement or proof authority."""
import hashlib
import json
import shutil
from pathlib import Path
import xxhash
from eth_abi import encode, decode
from eth_utils import keccak, to_checksum_address
from eth_utils.abi import collapse_if_tuple
import run

ZERO = bytes(32)
INSTANCE = (3).to_bytes(32, "big")
HEAD = (1).to_bytes(32, "big")
VKEY = (6).to_bytes(32, "big")
ORDERED = (2).to_bytes(32, "big")
RECEIVER = (4).to_bytes(32, "big")
MATURITY, WINDOW, LIMIT, EPOCH = 2, 50, 4, 7


def artifact():
    path = run.ROOT / "out/NativePublicationFixture.sol/NativePublicationFixture.json"
    a = json.loads(path.read_text())
    source = (run.ROOT / "test/NativePublicationFixture.sol").read_bytes()
    expected = a["metadata"]["sources"]["test/NativePublicationFixture.sol"]["keccak256"]
    run.check("0x" + keccak(source).hex() == expected, "stale fixture artifact")
    run.check(a["metadata"]["compiler"]["version"].startswith("0.8.30+"), "wrong compiler")
    return a


def twox(name):
    return b"".join(xxhash.xxh64(name.encode(), seed=i).intdigest().to_bytes(8, "little") for i in range(2))


def concat(data):
    return hashlib.blake2b(data, digest_size=16).digest() + data


def slot_key(address, slot):
    return "0x" + (twox("EVM") + twox("AccountStorages") + concat(bytes.fromhex(address[2:])) + concat(slot.to_bytes(32, "big"))).hex()


def layout_slots(layout, publication_id, count=3):
    entries = {x["label"]: x for x in layout["storage"]}
    run.check({k: int(entries[k]["slot"]) for k in ("records", "publications", "nativeBaseline")} == {"records": 0, "publications": 1, "nativeBaseline": 2}, "unexpected layout")
    types = layout["types"]
    record_type = types[types[entries["records"]["type"]]["base"]]
    pub_type = types[types[entries["publications"]["type"]]["value"]]
    run.check(int(record_type["numberOfBytes"]) == 96 and int(pub_type["numberOfBytes"]) == 224, "unexpected structure size")
    expected_record = {"digest": (0, 0, "bytes32"), "total": (1, 0, "uint128"), "height": (2, 0, "uint256")}
    run.check({m["label"]: (int(m["slot"]), m["offset"], types[m["type"]]["label"]) for m in record_type["members"]} == expected_record, "unexpected prefix layout")
    expected = {"orderedInputs": (0, 0), "predecessor": (1, 0), "epoch": (2, 0), "inputCount": (2, 8), "mode": (2, 16), "visibleCount": (2, 17), "eligibleCount": (3, 0), "height": (4, 0), "timestamp": (5, 0), "cutoff": (6, 0)}
    run.check({m["label"]: (int(m["slot"]), m["offset"]) for m in pub_type["members"]} == expected, "unexpected publication layout")
    base = int.from_bytes(keccak(bytes(32)), "big")
    pub = int.from_bytes(keccak(publication_id + (1).to_bytes(32, "big")), "big")
    return [0, 2] + [(base + i) % (1 << 256) for i in range(3 * (count + 1))] + [(pub + i) % (1 << 256) for i in range(7)]


def pub_id(address, visible, eligible, height, timestamp, cutoff):
    preimage = (b"ranvier/local-native-fixture-publication/v1\0" + (42).to_bytes(32, "big") + bytes.fromhex(address[2:]) + INSTANCE + ORDERED + (1).to_bytes(8, "big") + HEAD + EPOCH.to_bytes(8, "big") + bytes([0]) + visible.to_bytes(8, "big") + eligible.to_bytes(8, "big") + height.to_bytes(32, "big") + timestamp.to_bytes(32, "big") + cutoff.to_bytes(32, "big"))
    return preimage, hashlib.sha256(preimage).digest()


def read_compact(data, offset):
    run.check(offset < len(data), "truncated compact")
    mode = data[offset] & 3
    size = (1, 2, 4)[mode] if mode < 3 else (data[offset] >> 2) + 5
    raw = data[offset:offset + size]
    run.check(len(raw) == size, "truncated compact")
    value = int.from_bytes(raw, "little") >> 2 if mode < 3 else int.from_bytes(raw[1:], "little")
    run.check(compact(value) == raw, "noncanonical compact")
    return value, offset + size


def frontier_link(header, receipt, tx_hash):
    matches = [bytes.fromhex(log[2:]) for log in header["digest"]["logs"]
               if bytes.fromhex(log[2:]).startswith(b"\x04fron")]
    run.check(len(matches) == 1, "expected one Frontier consensus log")
    data = matches[0]
    length, pos = read_compact(data, 5)
    payload = data[pos:]
    run.check(len(payload) == length and len(payload) >= 34 and payload[0] == 1, "unsupported Frontier post-log")
    evm_hash = "0x" + payload[1:33].hex()
    count, pos = read_compact(payload, 33)
    run.check(len(payload) - pos == count * 32, "invalid Frontier transaction hashes")
    txs = ["0x" + payload[pos + i * 32:pos + (i + 1) * 32].hex() for i in range(count)]
    run.check(evm_hash.lower() == receipt["blockHash"].lower() and tx_hash.lower() in txs, "Frontier digest mismatch")
    return {"evm_block_hash": evm_hash, "transaction_hashes": txs}


def tx(node, to, payload, label, value=0):
    run.check(shutil.disk_usage(run.ROOT).free > 13 * 1024**3, "disk below signing threshold")
    nonce = int(node.rpc("eth_getTransactionCount", run.ALITH.address, "latest"), 16)
    signed = dict(chainId=42, nonce=nonce, gas=10_000_000, gasPrice=20_000_000_000, data=payload, value=value)
    if to: signed["to"] = to
    raw = run.ALITH.sign_transaction(signed).raw_transaction
    receipt = node.tx(to, payload, True, label, value)
    run.check(receipt["transactionHash"].lower() == "0x" + keccak(raw).hex(), "signed transaction mismatch")
    substrate_header = node.rpc("chain_getHeader", node.rows[-1]["substrate_block"])
    run.check(int(substrate_header["number"], 16) == int(receipt["blockNumber"], 16), "receipt/substrate height mismatch")
    evm_block = node.rpc("eth_getBlockByNumber", receipt["blockNumber"], False)
    run.check(evm_block["hash"] == receipt["blockHash"], "receipt/EVM block mismatch")
    run.check("0x" + hashlib.blake2b(scale_header(substrate_header), digest_size=32).hexdigest() == node.rows[-1]["substrate_block"], "header hash mismatch")
    node.rows[-1]["frontier_digest_link"] = frontier_link(substrate_header, receipt, "0x" + keccak(raw).hex())
    node.rows[-1]["raw_signed_transaction"] = "0x" + raw.hex()
    node.rows[-1]["receipt"] = receipt
    return receipt


def compact(value):
    if value < 1 << 6: return bytes([value << 2])
    if value < 1 << 14: return ((value << 2) | 1).to_bytes(2, "little")
    if value < 1 << 30: return ((value << 2) | 2).to_bytes(4, "little")
    raw = value.to_bytes((value.bit_length() + 7) // 8, "little")
    return bytes([((len(raw) - 4) << 2) | 3]) + raw


def scale_header(header):
    logs = header["digest"]["logs"]
    return (bytes.fromhex(header["parentHash"][2:]) + compact(int(header["number"],16))
            + bytes.fromhex(header["stateRoot"][2:]) + bytes.fromhex(header["extrinsicsRoot"][2:])
            + compact(len(logs)) + b"".join(bytes.fromhex(log[2:]) for log in logs))


def snapshot(node, block, address, slots, account):
    keys = {hex(s): slot_key(address, s) for s in slots}
    keys["System.Account"] = "0x" + (twox("System") + twox("Account") + concat(account)).hex()
    keylist = list(keys.values())
    calls = [("state_getReadProof", [keylist, block])] + [("state_getStorage", [key, block]) for key in keylist]
    responses = node.batch(calls)
    run.check(all("result" in x for x in responses), "RPC proof error")
    run.check(responses[0]["result"]["at"] == block, "wrong proof block")
    proof = responses[0]["result"]["proof"]
    run.check(len(proof) <= 10000 and sum(len(x) for x in proof) <= 16_000_000, "oversized proof")
    header = node.rpc("chain_getHeader", block)
    encoded = scale_header(header)
    run.check("0x" + hashlib.blake2b(encoded, digest_size=32).hexdigest() == block, "SCALE header hash mismatch")
    return {"frozen_block": block, "storage_keys_by_solidity_slot": keys, "calls": calls, "responses": responses, "header": header, "scale_header": "0x" + encoded.hex(), "runtime_version": node.rpc("state_getRuntimeVersion", block)}


def cases(node, genesis, report):
    a = artifact()
    verifier = json.loads((run.ROOT / "out/SP1VerifierGroth16.sol/SP1Verifier.json").read_text())
    v = tx(node, None, verifier["bytecode"]["object"], "deploy pinned verifier")
    vaddr = to_checksum_address(v["contractAddress"])
    vcode = node.rpc("eth_getCode", vaddr, "latest")
    vhash = keccak(bytes.fromhex(vcode[2:]))
    args = encode(["bytes32", "bytes32", "bytes32", "address", "bytes32", "uint64", "uint256", "uint256", "uint64"], [INSTANCE, HEAD, VKEY, vaddr, vhash, EPOCH, MATURITY, WINDOW, LIMIT])
    r = tx(node, None, a["bytecode"]["object"] + args.hex(), "deploy fixture")
    address = to_checksum_address(r["contractAddress"])
    report.update(fixture=address, fixture_source_sha256=hashlib.sha256((run.ROOT / "test/NativePublicationFixture.sol").read_bytes()).hexdigest(), compiler=a["metadata"]["compiler"], compiler_sources=a["metadata"]["sources"], fixture_code=node.rpc("eth_getCode", address, "latest"), verifier=vaddr, verifier_code_hash="0x" + vhash.hex(), storage_layout=a["storageLayout"])
    report["fixture_code_hash"] = "0x" + keccak(bytes.fromhex(report["fixture_code"][2:])).hex()
    before = node.get(address, "freeBalance()", (), ["uint256"])[0]
    r = tx(node, address, run.data("append(bytes32)", RECEIVER), "first measured deposit", 100000 * 10**9)
    after = node.get(address, "freeBalance()", (), ["uint256"])[0]
    run.check(after - before == 100000, "native balance delta mismatch")
    first_height = int(r["blockNumber"], 16)
    parent = node.rpc("chain_getBlockHash")
    prior = node.rpc("chain_getHeader", parent)
    empty = node.rpc("engine_createBlock", True, True, None)["hash"]
    empty_header = node.rpc("chain_getHeader", empty)
    run.check(empty_header["parentHash"] == parent and int(empty_header["number"], 16) == int(prior["number"], 16) + 1, "empty block did not advance")
    before_visible = node.get(address, "freeBalance()", (), ["uint256"])[0]
    visible_receipt = tx(node, address, run.data("append(bytes32)", RECEIVER), "visible immature deposit", 100001 * 10**9)
    after_visible = node.get(address, "freeBalance()", (), ["uint256"])[0]
    run.check(after_visible - before_visible == 100001, "visible native balance delta mismatch")
    visible_height = int(visible_receipt["blockNumber"], 16)
    report["visible_native_balance"] = {"before": before_visible, "after": after_visible}
    r = tx(node, address, run.data("publish(bytes32,uint64,bytes32,uint64,uint8)", ORDERED, 1, HEAD, EPOCH, 0), "publish")
    height = int(r["blockNumber"], 16)
    evm_block = node.rpc("eth_getBlockByHash", r["blockHash"], False)
    timestamp = int(evm_block["timestamp"], 16)
    preimage, pid = pub_id(address, 2, 1, height, timestamp, height - MATURITY)
    pub = node.get(address, "publication(bytes32)", (pid,), ["bytes32", "bytes32", "uint64", "uint64", "uint8", "uint64", "uint64", "uint256", "uint256", "uint256"])
    run.check(pub == (ORDERED, HEAD, EPOCH, 1, 0, 2, 1, height, timestamp, height - MATURITY) and first_height <= height - MATURITY < visible_height, "publication ID/context mismatch")
    block_pub = node.rows[-1]["substrate_block"]
    before_later = node.get(address, "freeBalance()", (), ["uint256"])[0]
    later_receipt = tx(node, address, run.data("append(bytes32)", RECEIVER), "later measured deposit", 100002 * 10**9)
    after_later = node.get(address, "freeBalance()", (), ["uint256"])[0]
    run.check(after_later - before_later == 100002, "later native balance delta mismatch")
    report["later_native_balance"] = {"before": before_later, "after": after_later}
    block_later = node.rows[-1]["substrate_block"]
    # Build ABI from the exact artifact rather than hardcoding nested tuple layout.
    entry = next(x for x in a["abi"] if x.get("name") == "precheck")
    signature = "precheck(" + ",".join(collapse_if_tuple(x) for x in entry["inputs"]) + ")"
    boundary0 = (0, ZERO, 0, 0, 0, 0, 0, 0, 0)
    digest1, total1 = node.get(address, "prefix(uint64)", (1,), ["bytes32", "uint128"])
    digest2, total2 = node.get(address, "prefix(uint64)", (2,), ["bytes32", "uint128"])
    digest3, total3 = node.get(address, "prefix(uint64)", (3,), ["bytes32", "uint128"])
    count = node.get(address, "count()", (), ["uint64"])[0]
    run.check(count == 3, "unexpected deposit count")
    later_evm_height = later_receipt["blockNumber"]
    run.check(int(node.rpc("chain_getHeader", block_later)["number"], 16) == int(later_evm_height, 16), "later block mismatch")
    def statement(count, digest, total, ordered=ORDERED):
        return (INSTANCE, VKEY, ZERO, ZERO, ZERO, HEAD, 0, EPOCH, 0, 1, 0, ordered, ZERO, ZERO, ZERO, ZERO, 0, ZERO, 0, boundary0, (count, digest, total, 0, 0, 0, 0, 0, 0), 0, ZERO)
    results = {}
    for label, st in (("eligible", statement(1,digest1,total1)), ("visible_immature", statement(2,digest2,total2)), ("later", statement(3,digest3,total3)), ("stale", statement(0,ZERO,0)), ("mismatched", statement(1,digest1,total1,ZERO))):
        data = "0x" + (keccak(text=signature)[:4] + encode([collapse_if_tuple(x) for x in entry["inputs"]], [pid, st])).hex()
        response = node.batch([("eth_call", [{"to": address, "data": data}, later_evm_height])])[0]
        results[label] = response
        if label == "eligible":
            run.check(response.get("result") == "0x", (label, response))
        else:
            run.check(response.get("error", {}).get("data") == "0x" + keccak(text="Invalid()")[:4].hex(), (label, response))
    slots = layout_slots(a["storageLayout"], pid, count=count)
    account = node.get(run.MAPPING, "addressMapping(address)", (address,), ["bytes32"])[0]
    report["fixture_native_account"] = account
    report.update(publication_id="0x" + pid.hex(), publication_preimage="0x" + preimage.hex(), publication=pub, eligibility=results, native_balance_before=before, native_balance_after=after, metadata=node.rpc("state_getMetadata", block_pub), captures=[snapshot(node, block_pub, address, slots, account), snapshot(node, block_later, address, slots, account)], limitations="Private development fixture; no finality, accepted proof, mint, payout or production custody.")
