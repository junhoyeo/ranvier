# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Private A submission sender, requiring local verification receipts.

No CLI. Do not call before independent review and explicit approval. This uses
trusted-local exclusive writers and protected evidence; receipts are assertions,
not cryptographic attestations. A same-user writer can alter evidence, and a
successful RPC observation is not finality or authenticated receipt evidence.
"""
import fcntl
import hashlib
import json
import os
import re
import stat
import threading
from pathlib import Path

import native_deposit_execute as deposit
import native_deposit_outcome as outcome
import native_publication_a_verify as publication
import native_settlement as native
import private_settlement as core

RUN = native.RUN_DIR
EVIDENCE = native.DEPOSIT_EVIDENCE
PROOF_DIR = RUN / "a-proof-verification-d4deed5e"
PUBLICATION_BUNDLE = RUN / "publication-a-bundle-c0213ef-first-descendant"
DEPOSIT_BUNDLE = RUN / "deposit-bundle-c0213ef-first-descendant"
MANIFEST_SHA256 = "9b4b00f52d14df9b3a74352281f221e3c92fb684799eadcc11953a4c2e637261"
PREFIX = "submission-a-"
GAS = 10_000_000
GAS_PRICE = 20_000_000_000
NONCE = 5
CALLDATA_SELECTOR = bytes.fromhex("18b4d61d")
CALLDATA_SIZE = 1732
CALLDATA_SHA256 = "53ab53ce9f7dc250f1f59eaf0748f8d94d9d8999aa955e4c629384ebc2f2b067"
INPUT_SIZES = {"proof":2567,"proof.solidity":356,"expected":873,"elf":26914064}


def _regular_bytes(path):
    fd = os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        core.run.check(stat.S_ISREG(os.fstat(fd).st_mode), "evidence must be a regular file")
        with os.fdopen(fd,"rb",closefd=False) as file:
            return file.read()
    finally:
        os.close(fd)


def proof_inputs():
    """Use pinned input inventory and trusted-local receipts, not chain proof."""
    manifest_bytes = _regular_bytes(PROOF_DIR/"snapshot-manifest.json")
    core.run.check(hashlib.sha256(manifest_bytes).hexdigest() == MANIFEST_SHA256, "proof manifest mismatch")
    manifest = json.loads(manifest_bytes)
    core.run.check(set(manifest["inputs"]) == set(INPUT_SIZES), "wrong snapshot inventory")
    inputs = {}
    for name,size in INPUT_SIZES.items():
        spec = manifest["inputs"][name]
        data = _regular_bytes(PROOF_DIR/"inputs"/name)
        core.run.check(spec["size"] == size and len(data) == size
            and hashlib.sha256(data).hexdigest() == spec["sha256"], "proof snapshot mismatch")
        inputs[name] = data
    core.run.check(hashlib.sha256(inputs["elf"]).hexdigest() == core.ELF_SHA256,
        "wrong guest ELF")
    for name in ("sdk","rust","forge","native"):
        row = json.loads(_regular_bytes(PROOF_DIR/"check-receipts"/(name+".json")))
        core.run.check(set(row) == {"check","snapshot_manifest_sha256","valid","mutated_public",
                "mutated_proof","evidence_sha256"}
            and row["check"] == name and row["snapshot_manifest_sha256"] == MANIFEST_SHA256
            and row["valid"] == "PASS" and row["mutated_public"] == row["mutated_proof"] == "REJECTED"
            and isinstance(row["evidence_sha256"],str)
            and re.fullmatch(r"[0-9a-f]{64}",row["evidence_sha256"]), "invalid verification receipt")
    return inputs


def _check_calldata(payload):
    core.run.check(isinstance(payload,str) and re.fullmatch(r"0x[0-9a-f]+",payload) is not None,
        "invalid submission calldata")
    data = bytes.fromhex(payload[2:])
    core.run.check(len(data) == CALLDATA_SIZE and data[:4] == CALLDATA_SELECTOR
        and hashlib.sha256(data).hexdigest() == CALLDATA_SHA256, "submission calldata pin mismatch")
    return data


def prepare(inputs, authenticated, dep):
    prepared = core.prepare_submission(dep,inputs["expected"],inputs["proof.solidity"])
    s = prepared["statement"]
    p = authenticated["publication"]
    core.run.check(prepared["publication_id"] == authenticated["publication_id"]
        and core.byte32(s["ordered_inputs"]) == core.byte32(p["ordered_inputs"])
        and core.byte32(s["predecessor"]) == bytes(32)
        and s["height"] == 1 and s["epoch"] == p["epoch"] == core.EPOCH
        and s["mode"] == p["mode"] == 0 and s["input_count"] == p["input_count"] == 2,
        "submission public does not match verified publication")
    _check_calldata(prepared["submit_calldata"])
    return prepared


def _inventory():
    allowed = {PREFIX+name+".json" for name in ("intent","tx","observation")}
    present = set()
    for path in EVIDENCE.iterdir():
        if path.name.startswith(PREFIX):
            core.run.check(path.name in allowed and path.is_file() and not path.is_symlink(), "orphan submission output")
            present.add(path.name)
    core.run.check(PREFIX+"tx.json" not in present or PREFIX+"intent.json" in present,
        "receipt without intent")
    core.run.check(PREFIX+"observation.json" not in present or PREFIX+"tx.json" in present,
        "observation without receipt")
    return present


def _validate_intent(payload):
    _check_calldata(payload)
    data = (EVIDENCE/(PREFIX+"intent.json")).read_bytes()
    intent = json.loads(data)
    digest = native.verify_signed_deposit_intent(data, signer=core.run.ALITH.address, chain_id=42,
        nonce=NONCE, inbox=outcome.VAULT, value=0, calldata=bytes.fromhex(payload[2:]),
        gas_price=GAS_PRICE, gas=GAS)
    return intent["signed_raw"],digest


def _batch_results(node, calls):
    rows = node.batch(calls)
    core.run.check(isinstance(rows,list) and len(rows) == len(calls)
        and all(isinstance(row,dict) and row.get("jsonrpc") == "2.0"
            and type(row.get("id")) is int and row["id"] == index
            and "result" in row and "error" not in row
            for index,row in enumerate(rows)), "invalid submission preflight batch")
    return [row["result"] for row in rows]


def _dry_run(node, payload, dep):
    _check_calldata(payload)
    head = node.rpc("eth_getBlockByNumber","latest",False)
    block_hash = head["hash"]
    core.run.check(isinstance(block_hash,str) and re.fullmatch(r"0x[0-9a-fA-F]{64}",block_hash),
        "invalid latest block hash")
    selector = {"blockHash":block_hash,"requireCanonical":True}
    def call(to,signature,args=()):
        return ("eth_call",[{"to":to,"data":core.run.data(signature,*args)},selector])
    # JSON-RPC batches are not atomic. EIP-1898 pins state and the final head
    # observation detects only some drift; trusted-local writer isolation holds.
    calls = [("eth_getCode",[outcome.VAULT,selector]),
        call(outcome.VAULT,"acceptedHead()"), call(outcome.VAULT,"acceptedHeight()"),
        call(outcome.VAULT,"acceptedRoot()"), call(outcome.VAULT,"acceptedVersion()"),
        call(core.run.MAPPING,"addressMapping(address)",(outcome.VAULT,)),
        ("eth_call",[{"from":core.run.ALITH.address,"to":outcome.VAULT,"value":"0x0",
            "gas":hex(GAS),"gasPrice":hex(GAS_PRICE),"data":payload},selector]),
        ("eth_getTransactionCount",[core.run.ALITH.address,"latest"]),
        ("eth_getTransactionCount",[core.run.ALITH.address,"pending"]),
        ("eth_getBlockByNumber",["latest",False])]
    code,accepted_head,height,root,version,mapped,simulation,latest,pending,final_head = _batch_results(node,calls)
    core.run.check(isinstance(code,str) and code.startswith("0x")
        and hashlib.sha256(bytes.fromhex(code[2:])).hexdigest() == dep["vault_runtime_sha256"],
        "live vault code changed")
    def decode(value, typ):
        core.run.check(isinstance(value,str) and value.startswith("0x"), "invalid preflight call output")
        encoded = bytes.fromhex(value[2:])
        core.run.check(len(encoded) == 32, "invalid preflight call output length")
        return core.decode([typ],encoded)[0]
    core.run.check(decode(accepted_head,"bytes32") == bytes(32)
        and decode(height,"uint64") == 0 and decode(root,"bytes32") == core.GENESIS
        and decode(version,"uint64") == 0 and decode(mapped,"bytes32") == outcome.VAULT_ACCOUNT,
        "live vault state changed")
    core.run.check(simulation == "0x", "submission simulation failed")
    core.run.check(int(latest,16) == int(pending,16) == NONCE, "wrong signer nonce or pending transaction")
    core.run.check(isinstance(final_head,dict) and final_head.get("hash") == block_hash,
        "head changed during submission simulation")
    return block_hash


def _recheck_head_nonce(node, block_hash):
    calls = [("eth_getTransactionCount",[core.run.ALITH.address,"latest"]),
        ("eth_getTransactionCount",[core.run.ALITH.address,"pending"]),
        ("eth_getBlockByNumber",["latest",False])]
    latest,pending,head = _batch_results(node,calls)
    core.run.check(int(latest,16) == int(pending,16) == NONCE
        and isinstance(head,dict) and head.get("hash") == block_hash,
        "head or signer nonce changed before signing")


class _OneShot:
    def __init__(self,node,payload,digest):
        self.node,self.payload,self.digest = node,payload,digest
        self.lock=threading.Lock()
        self.used=False

    def send(self, raw):
        with self.lock:
            core.run.check(not self.used, "submission send already attempted")
            self.used=True
        saved,actual = _validate_intent(self.payload)
        core.run.check(raw == saved and actual == self.digest, "submission intent mismatch")
        checked = self.node.checked()
        rows = checked.batch([("eth_sendRawTransaction",[raw])])
        self.node.checked()
        core.run.check(len(rows)==1 and rows[0].get("result","").lower() == self.digest
            and "error" not in rows[0], "wrong submission broadcast hash")


def _observe(node,result,prepared,digest):
    tx,receipt = result["transaction"],result["receipt"]
    s=prepared["statement"]
    head="0x"+hashlib.sha256(bytes.fromhex(prepared["public_hex"])).hexdigest()
    core.run.check(result["hash"] == tx["hash"] == receipt["transactionHash"] == digest
        and tx["from"].lower() == receipt["from"].lower() == core.run.ALITH.address.lower()
        and tx["to"].lower() == receipt["to"].lower() == outcome.VAULT.lower()
        and int(tx["chainId"],16) == 42 and int(tx["nonce"],16) == NONCE
        and int(tx["value"],16) == 0 and int(tx["gas"],16) == GAS
        and int(tx["gasPrice"],16) == GAS_PRICE and tx["input"].lower() == prepared["submit_calldata"].lower()
        and tx["blockHash"] == receipt["blockHash"]
        and tx["blockNumber"] == receipt["blockNumber"]
        and tx["transactionIndex"] == receipt["transactionIndex"]
        and int(receipt["status"],16) == 1, "submission transaction/receipt mismatch")
    topic="0x"+core.keccak(text="HeadAccepted(uint64,bytes32,uint64,uint64,bytes32,bytes32,uint64,uint128)").hex()
    logs=receipt["logs"]
    core.run.check(len(logs)==1 and logs[0]["address"].lower()==outcome.VAULT.lower()
        and [x.lower() for x in logs[0]["topics"]] == [topic,"0x"+(1).to_bytes(32,"big").hex()]
        and logs[0]["transactionHash"] == digest and logs[0]["blockHash"] == receipt["blockHash"]
        and logs[0]["blockNumber"] == receipt["blockNumber"]
        and logs[0]["transactionIndex"] == receipt["transactionIndex"]
        and logs[0].get("removed") is False, "wrong HeadAccepted log")
    event_types=["bytes32","uint64","uint64","bytes32","bytes32","uint64","uint128"]
    encoded_data=logs[0]["data"]
    core.run.check(isinstance(encoded_data,str) and encoded_data.startswith("0x"), "invalid HeadAccepted data")
    event_data=bytes.fromhex(encoded_data[2:])
    core.run.check(len(event_data) == 224, "wrong HeadAccepted data length")
    decoded=core.decode(event_types,event_data)
    core.run.check(core.encode(event_types,decoded) == event_data, "noncanonical HeadAccepted data")
    core.run.check(decoded == (bytes.fromhex(head[2:]),s["epoch"],s["outbox_count"],core.byte32(s["outbox_root"]),
        core.byte32(s["post_state_root"]),s["post_version"],s["new"]["supply"]), "wrong accepted event")
    number=int(receipt["blockNumber"],16)
    core.run.check(number > 0, "invalid submission block number")
    evm=node.rpc("eth_getBlockByHash",receipt["blockHash"],False)
    parent=node.rpc("eth_getBlockByHash",evm["parentHash"],False)
    substrate,mapped=deposit._mapped_block(node,number,receipt["blockHash"])
    parent_substrate,parent_mapped=deposit._mapped_block(node,number-1,parent["hash"])
    core.run.check(evm["hash"] == receipt["blockHash"] and int(evm["number"],16) == number
        and parent["hash"].lower() == evm["parentHash"].lower()
        and int(parent["number"],16)+1 == number
        and mapped["substrate_parent"] == parent_substrate.lower()
        and [item.lower() for item in evm["transactions"]] == [digest]
        and mapped["transaction_hashes"] == [digest] and int(receipt["transactionIndex"],16) == 0
        and node.rpc("chain_getBlockHash",number) == substrate
        and node.rpc("chain_getBlockHash",number-1) == parent_substrate,
        "submission block mapping mismatch")
    block={"blockHash":receipt["blockHash"],"requireCanonical":True}
    calls=[("acceptedHead()",(),["bytes32"]),("acceptedHeight()",(),["uint64"]),
        ("acceptedRoot()",(),["bytes32"]),("acceptedVersion()",(),["uint64"]),
        ("acceptedEpoch()",(),["uint64"]), ("outboxOf(uint64)",(1,),["uint64","bytes32"]),
        ("acceptedBoundary()",(),["uint64","bytes32"]+["uint128"]*7),
        ("boundaryAt(uint64)",(1,),["(uint64,bytes32,uint128,uint128,uint128,uint128,uint128,uint128,uint128)"])]
    values=[core.call(node,outcome.VAULT,sig,args,types,block) for sig,args,types in calls]
    core.run.check(values == [(bytes.fromhex(head[2:]),),(1,),(core.byte32(s["post_state_root"]),),
        (s["post_version"],),(s["epoch"],),(s["outbox_count"],core.byte32(s["outbox_root"])),
        core.boundary_tuple(s["new"]),(core.boundary_tuple(s["new"]),)], "accepted state mismatch")
    return {"scope":"provisional RPC observation, not finalized", "transaction_hash":digest,
        "transaction":tx, "publication_id":prepared["publication_id"],
        "ethereum_block":evm, "ethereum_parent":parent,
        "substrate_mapping":mapped, "substrate_parent_mapping":parent_mapped,
        "accepted_head":head, "post_root":s["post_state_root"], "post_version":s["post_version"],
        "boundary":s["new"]}


def execute():
    """One-shot sender; recovery reads only the existing transaction hash."""
    with (RUN/"alith-signer.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        found=_inventory()
        inputs=proof_inputs()
        authenticated=publication.verify(PUBLICATION_BUNDLE,DEPOSIT_BUNDLE,RUN)
        manifest=(EVIDENCE/"deployment.json").read_bytes()
        core.run.check(hashlib.sha256(manifest).hexdigest()==outcome.MANIFEST_SHA256, "deployment manifest mismatch")
        dep=json.loads(manifest)
        prepared=prepare(inputs,authenticated,dep)
        prepared["public_hex"]=inputs["expected"].hex()
        payload=prepared["submit_calldata"]
        module,live=native.load_pinned_runner()
        node=native.CheckedNode(module,live,RUN,EVIDENCE)
        if PREFIX+"intent.json" not in found:
            dry_head=_dry_run(node,payload,dep)
            core.run.check(proof_inputs()==inputs, "proof snapshot changed before signing")
            _recheck_head_nonce(node,dry_head)
            _check_calldata(payload)
            request=dict(chainId=42,nonce=NONCE,gas=GAS,gasPrice=GAS_PRICE,
                to=outcome.VAULT,data=payload,value=0)
            raw=bytes(core.run.ALITH.sign_transaction(request).raw_transaction)
            digest="0x"+core.keccak(raw).hex()
            core.write_new(EVIDENCE/(PREFIX+"intent.json"),{"chain_id":42,"sender":core.run.ALITH.address,
                "nonce":NONCE,"to":outcome.VAULT,"value":0,
                "input_sha256":hashlib.sha256(bytes.fromhex(payload[2:])).hexdigest(),
                "signed_raw":"0x"+raw.hex(),"signed_tx_hash":digest})
            raw,digest=_validate_intent(payload)
            _OneShot(node,payload,digest).send(raw)
            result=deposit._wait_new_receipt(node,digest)
        else:
            _,digest=_validate_intent(payload)
            result=deposit._receipt_result(node,digest)
        # Persist the exact observation before interpreting the status.
        core.write_same_or_new(EVIDENCE/(PREFIX+"tx.json"),result)
        observed=_observe(node,result,prepared,digest)
        core.write_same_or_new(EVIDENCE/(PREFIX+"observation.json"),observed)
        return observed
