# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Private publication A sender; not proof, finality or authorization.

No CLI is provided. Never call execute before independent review and explicit
approval. Results are provisional RPC observations, requiring authenticated
receipt, header ancestry, and seven-slot storage proofs before use.
"""
import fcntl
import hashlib
import json
from pathlib import Path

import native_deposit_execute as deposit
import native_deposit_witness_builder as witness
import native_frontier_mapping as mapping
import native_publication_snapshot as snapshot
import native_publication_transport as transport
import native_settlement as native
import retrospective_deposit_bundle as retrospective

core = native.core
RUN = native.RUN_DIR
EVIDENCE = native.DEPOSIT_EVIDENCE
PREFIX = "publication-a-"


def _inventory():
    allowed = {PREFIX + name + ".json" for name in ("preflight", "seal", "intent", "tx", "observation")}
    found = set()
    for item in EVIDENCE.iterdir():
        if item.name.startswith(PREFIX):
            core.run.check(item.name in allowed and item.is_file() and not item.is_symlink(), "orphan publication output")
            found.add(item.name)
    core.run.check(not found or {PREFIX+"preflight.json", PREFIX+"seal.json"} <= found,
        "incomplete publication preflight")
    for name in ("tx", "observation"):
        core.run.check(PREFIX+name+".json" not in found or PREFIX+"intent.json" in found,
            "publication output without intent")
    core.run.check(PREFIX+"observation.json" not in found or PREFIX+"tx.json" in found,
        "publication observation without receipt")
    return found


def _bundle_identity(verified):
    return hashlib.sha256(json.dumps(verified["input_sha256"],sort_keys=True,separators=(",",":")).encode()).hexdigest()


def _intent(ordered):
    core.run.check(ordered == transport.EXPECTED_ORDERED_INPUTS, "wrong issuance digest")
    payload = core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)", ordered,2,bytes(32),7,0)
    request = dict(chainId=42,nonce=4,gas=10_000_000,gasPrice=20_000_000_000,
        to=native.DEPOSIT_INBOX,data=payload,value=0)
    raw = bytes(core.run.ALITH.sign_transaction(request).raw_transaction)
    digest = "0x"+core.keccak(raw).hex()
    core.write_new(EVIDENCE/(PREFIX+"intent.json"), {"chain_id":42,"sender":core.run.ALITH.address,
        "nonce":4,"to":native.DEPOSIT_INBOX,"value":0,
        "input_sha256":hashlib.sha256(bytes.fromhex(payload[2:])).hexdigest(),
        "signed_raw":"0x"+raw.hex(),"signed_tx_hash":digest})
    return "0x"+raw.hex(),digest


def _validate_intent(ordered):
    intent = json.loads((EVIDENCE/(PREFIX+"intent.json")).read_bytes())
    raw,digest = intent["signed_raw"],intent["signed_tx_hash"]
    transport.verify_raw(raw,EVIDENCE,transport.PublicationContext(ordered,digest))
    return raw,digest


def _publication_id(ordered,height,timestamp):
    cutoff = height-2
    data = (b"ranvier/local-native-inbox-publication/v1\0" + (42).to_bytes(32,"big")
        + bytes.fromhex(native.DEPOSIT_INBOX[2:]) + core.INSTANCE + ordered + (2).to_bytes(8,"big")
        + bytes(32) + (7).to_bytes(8,"big") + bytes([0]) + (2).to_bytes(8,"big")
        + (2).to_bytes(8,"big") + height.to_bytes(32,"big") + timestamp.to_bytes(32,"big")
        + cutoff.to_bytes(32,"big"))
    return hashlib.sha256(data).digest()


def _observe(node,result,digest,ordered):
    tx,receipt = result["transaction"],result["receipt"]
    block = node.rpc("eth_getBlockByHash",receipt["blockHash"],False)
    height,timestamp = int(block["number"],16),int(block["timestamp"],16)
    core.run.check(height >= 1192, "deposits not mature at publication")
    parent = node.rpc("eth_getBlockByHash",block["parentHash"],False)
    sub, mapped = deposit._mapped_block(node,height,block["hash"])
    parent_sub,_ = deposit._mapped_block(node,height-1,parent["hash"])
    core.run.check(mapped["substrate_parent"] == parent_sub.lower()
        and parent["hash"].lower() == block["parentHash"].lower()
        and int(parent["number"],16)+1 == height
        and mapped["transaction_hashes"] == [digest]
        and [x.lower() for x in block["transactions"]] == [digest]
        and int(tx["transactionIndex"],16) == int(receipt["transactionIndex"],16) == 0
        and result["hash"].lower() == tx["hash"].lower() == receipt["transactionHash"].lower() == digest
        and int(receipt["status"],16) == 1 and receipt.get("contractAddress") is None
        and tx["blockHash"].lower() == receipt["blockHash"].lower() == block["hash"].lower()
        and int(tx["blockNumber"],16) == int(receipt["blockNumber"],16) == height
        and tx["from"].lower() == receipt["from"].lower() == core.run.ALITH.address.lower()
        and tx["to"].lower() == receipt["to"].lower() == native.DEPOSIT_INBOX.lower()
        and int(tx["nonce"],16) == 4 and int(tx["chainId"],16) == 42 and int(tx["value"],16) == 0
        and int(tx["gas"],16) == 10_000_000 and int(tx["gasPrice"],16) == 20_000_000_000
        and tx["input"].lower() == core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",ordered,2,bytes(32),7,0).lower()
        and receipt["logs"] == [], "publication transaction or block mismatch")
    pid = _publication_id(ordered,height,timestamp)
    packed = 7 | (2<<64) | (2<<136)
    expected = [ordered,bytes(32),core.evm_word(packed),core.evm_word(2),
        core.evm_word(height),core.evm_word(timestamp),core.evm_word(height-2)]
    keys = core.inbox_publication_keys(native.DEPOSIT_INBOX,"0x"+pid.hex())
    calls = [("state_getStorage",[key,sub]) for key in keys]
    call_data = core.run.data("publication(bytes32)",pid)
    calls += [("eth_call",[{"to":native.DEPOSIT_INBOX,"data":call_data},hex(height)]),
        ("chain_getBlockHash",[height])]
    rows = node.batch(calls)
    core.run.check(len(rows) == len(calls) and all(row.get("jsonrpc") == "2.0" and row.get("id") == i
        and "result" in row and "error" not in row for i,row in enumerate(rows)), "publication readback failed")
    data = [row["result"] for row in rows]
    words = [bytes(32) if raw is None else bytes.fromhex(raw.removeprefix("0x")) for raw in data[:7]]
    core.run.check(words == expected and data[-1] == sub, "publication storage or canonical mapping changed")
    types = ["bytes32","bytes32","uint64","uint64","uint8","uint64","uint64","uint256","uint256","uint256"]
    decoded = core.decode(types,bytes.fromhex(data[7].removeprefix("0x")))
    core.run.check(decoded == (ordered,bytes(32),7,2,0,2,2,height,timestamp,height-2),
        "publication ABI readback mismatch")
    return {"scope":"provisional RPC observation; not authenticated or finalized", "result":result,
        "publication_id":"0x"+pid.hex(), "ordered_inputs":"0x"+ordered.hex(), "block":block,
        "parent":parent, "substrate_mapping":mapped, "substrate_parent":parent_sub,
        "storage_keys":keys,"storage_words":["0x"+word.hex() for word in words]}


def execute(bundle):
    """Verify bundle and recover or send once; explicit review required first."""
    core.run.check(isinstance(bundle,Path) and native.RUN_DIR == RUN and native.DEPOSIT_EVIDENCE == EVIDENCE,
        "wrong bundle or native run")
    with (RUN/"alith-signer.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        found = _inventory()
        verified = retrospective.verify(bundle,RUN)
        issuance = witness.export_verified(verified)
        ordered = hashlib.sha3_256(issuance).digest()
        core.run.check(ordered == transport.EXPECTED_ORDERED_INPUTS, "wrong verified issuance digest")
        identity = _bundle_identity(verified)
        preflight = EVIDENCE/(PREFIX+"preflight.json"); seal = EVIDENCE/(PREFIX+"seal.json")
        if found:
            saved = preflight.read_bytes()
            core.run.check(json.loads(seal.read_bytes()) == {"sha256":hashlib.sha256(saved).hexdigest(),
                "run_identity":native.RUN_ID,"bundle_sha256":identity,"ordered_inputs":"0x"+ordered.hex()},
                "publication preflight seal mismatch")
        if PREFIX+"intent.json" in found: _validate_intent(ordered)
        native_module,live = native.load_pinned_runner()
        checked = native.CheckedNode(native_module,live,RUN,EVIDENCE)
        intent_path = EVIDENCE/(PREFIX+"intent.json")
        if not intent_path.exists():
            fresh = snapshot._snapshot(verified,checked)
            core.run.check(fresh["ordered_inputs"] == "0x"+ordered.hex() and fresh["nonce"] == 4
                and fresh["block_number"] >= 1192, "publication preflight mismatch or immature deposits")
            if not found:
                core.write_new(preflight,fresh)
                saved = preflight.read_bytes()
                core.write_new(seal,{"sha256":hashlib.sha256(saved).hexdigest(),"run_identity":native.RUN_ID,
                    "bundle_sha256":identity,"ordered_inputs":"0x"+ordered.hex()})
            raw,digest = _intent(ordered)
            _validate_intent(ordered)
            node = transport.ReviewedPublicationNode(checked,transport.PublicationContext(ordered,digest))
            sent = node.rpc("eth_sendRawTransaction",raw)
            core.run.check(isinstance(sent,str) and sent.lower() == digest, "publication broadcast hash mismatch")
            result = deposit._wait_new_receipt(checked,digest)
        else:
            _,digest = _validate_intent(ordered)
            result = deposit._receipt_result(checked,digest)
        core.write_same_or_new(EVIDENCE/(PREFIX+"tx.json"),result)
        core.run.check(int(result["receipt"]["status"],16) == 1, "publication reverted")
        observed = _observe(checked,result,digest,ordered)
        core.write_same_or_new(EVIDENCE/(PREFIX+"observation.json"),observed)
        return observed
