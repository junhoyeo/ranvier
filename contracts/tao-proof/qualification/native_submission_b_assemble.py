# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Assemble unverified B submission snapshots offline; never signs or sends.

The result is NOT acceptance. Verify with native_submission_b_evidence only
once a later actual justification exists and the verifier has been reviewed.
"""
import hashlib
import json
from pathlib import Path

import native_deployment_receipt as receipt
import native_frontier_mapping as mapping
import native_submission_b_evidence as verify_b
import private_settlement as core
import retrospective_deposit_assemble as safe
import retrospective_deposit_bundle as deposits
import retrospective_deposit_collect as collector

STAGE_MANIFEST_SHA256 = "3ae98f13451c14b0fcbc3ad9cab0686905ca6a512b9daf64e607cb2feffffb67"
RAW_MANIFEST_SHA256 = "4906c94f57b401321d0c7e7fa27770f44c8d70f36ce83b3be9b14c09be3c1b78"
BOUNDARY_MANIFEST_SHA256 = "efbdf3e88b5c714f73025b44359fed9708687490256adca3dab7c69d3d38b041"


def assemble(capture,evidence,stage,raw,boundary,claims,proof,extrinsic_index):
    """Return unverified bundle bytes; no RPC, cryptographic proof or writes."""
    capture,evidence,stage,raw,boundary,claims,proof=map(Path,(capture,evidence,stage,raw,boundary,claims,proof))
    check=core.run.check
    read=safe.read_no_symlinks
    def load(path): return json.loads(read(path))
    def encode(obj): return (json.dumps(obj,sort_keys=True,indent=2)+"\n").encode()
    def digest(data): return hashlib.sha256(data).hexdigest()
    files={"capture.json":read(capture/"capture.json"),"export.bin":read(capture/"export.bin"),
        "manifest.json":read(evidence/"deployment.json"),"intent.json":read(evidence/"submission-b-intent.json"),
        "tx.json":read(evidence/"submission-b-tx.json"),"expected":read(proof/"expected"),
        "proof.solidity":read(proof/"proof.solidity")}
    check(digest(files["manifest.json"])==verify_b.outcome.MANIFEST_SHA256
        and len(files["expected"])==873 and digest(files["expected"])==verify_b.HEAD
        and len(files["proof.solidity"])==356 and digest(files["proof.solidity"])==verify_b.SOLIDITY_SHA,
        "wrong pinned manifest, public or proof")
    dep=json.loads(files["manifest.json"])
    prepared=core.prepare_submission(dep,files["expected"],files["proof.solidity"],verify_b.LEAF)
    calldata=bytes.fromhex(prepared["submit_calldata"][2:])
    check(len(calldata)==1732 and digest(calldata)==verify_b.CALLDATA_SHA,"wrong submission calldata")
    txhash=verify_b.native.verify_signed_deposit_intent(files["intent.json"],signer=core.run.ALITH.address,
        chain_id=42,nonce=7,inbox=verify_b.outcome.VAULT,value=0,calldata=calldata,
        gas_price=20_000_000_000,gas=10_000_000)
    journal=json.loads(files["tx.json"]); tx=journal["transaction"]; claimed=journal["receipt"]
    check(journal["hash"]==tx["hash"]==claimed["transactionHash"]==txhash
        and tx["input"].lower()=="0x"+calldata.hex() and int(claimed["status"],16)==1,
        "wrong journal")
    height=int(claimed["blockNumber"],16)
    check(type(extrinsic_index) is int and extrinsic_index>=0 and height>0,"bad height or index")
    stage_manifest=read(stage/"manifest.json"); raw_manifest=read(raw/"manifest.json")
    check(digest(stage_manifest)==STAGE_MANIFEST_SHA256 and digest(raw_manifest)==RAW_MANIFEST_SHA256,
        "wrong stage or raw manifest")
    stages=json.loads(stage_manifest)["stages"]
    parent_name=f"parent{height}"; post_name=f"block{height}"
    check(set(stages)=={parent_name,post_name},"wrong stages")
    raw_rows=json.loads(raw_manifest)["files"]
    raw_pins={row["file"]:row["sha256"] for row in raw_rows}
    expected={post_name+"-block.json",post_name+"-code.json",post_name+"-pending.json",
        post_name+"-receipts.json",parent_name+"-code.json",parent_name+"-pending.json"}
    check(len(raw_rows)==len(raw_pins) and set(raw_pins)==expected,"wrong raw proof inventory")
    raw_data={name:read(raw/name) for name in expected}
    check(all(digest(data)==raw_pins[name] for name,data in raw_data.items()),"raw proof changed")
    block=stages[post_name]["block"]; parent=stages[parent_name]["block"]
    rawblock=json.loads(raw_data[post_name+"-block.json"])["result"]["block"]
    header=rawblock["header"]; mapped=mapping.map_header(header,block,claimed["blockHash"])
    check(mapped["number"]==height and mapped["substrate_parent"]==parent
        and mapped["transaction_hashes"]==[txhash] and extrinsic_index<len(rawblock["extrinsics"]),"wrong provisional block mapping")
    keys=deposits._keys()
    for dest,name,at in (("parent",parent_name,parent),("post",post_name,block)):
        entry=stages[name]
        check(entry["block"]==at and set(entry["files"])==set(keys),"wrong stage proof inventory")
        for name,key in keys.items():
            data=read(stage/entry_name(dest,height)/(name+".json")); row=json.loads(data)
            check(entry["files"][name]=={"key":key,"sha256":digest(data)}
                and row["key"]==key and row["result"]["at"]==at,"wrong stage proof binding")
            files[f"{dest}-proofs/{name}.json"]=data
    def proof_at(name,key,at):
        row=json.loads(raw_data[name])
        check(row["key"]==key and row["result"]["at"]==at and isinstance(row["result"]["proof"],list),"wrong raw proof binding")
        return row["result"]
    meta=json.loads(files["capture.json"])
    ev={"export":"export.bin","finalized_hash":meta["finalized_head"],"block_hash":block,
        "header_scale":"0x"+mapping._pinned_encoder()(header).hex(),"extrinsic_index":extrinsic_index,
        "extrinsic_scale":rawblock["extrinsics"][extrinsic_index],"transaction_hash":txhash,
        "allowed_transaction_hashes":[txhash],
        "receipt_proof":proof_at(post_name+"-receipts.json",receipt.REC_KEY,block),
        "parent_code_proof":proof_at(parent_name+"-code.json",receipt.CODE_KEY,parent),
        "target_code_proof":proof_at(post_name+"-code.json",receipt.CODE_KEY,block),
        "parent_pending_proof":proof_at(parent_name+"-pending.json",receipt.PENDING_KEY,parent),
        "target_pending_proof":proof_at(post_name+"-pending.json",receipt.PENDING_KEY,block)}
    files["receipt.json"]=encode(ev)
    source_names={"outbox_count":"outbox_count_0", "outbox_root":"outbox_root_0",
        "position":"spent_position", "intent":"spent_intent"}
    manifest_bytes=read(boundary/"manifest.json")
    check(digest(manifest_bytes)==BOUNDARY_MANIFEST_SHA256
        and read(claims/"manifest.json")==manifest_bytes,"wrong boundary manifest")
    extra_manifest=json.loads(manifest_bytes)
    groups=(("boundary",boundary,verify_b.boundary_keys()),("claim",claims,verify_b.claim_keys()))
    expected_keys={source_names.get(name,name):key for _,_,proofkeys in groups for name,key in proofkeys.items()}
    check(extra_manifest["block"]==block and extra_manifest["keys"]==expected_keys
        and set(extra_manifest["files"])=={name+".json" for name in expected_keys},"wrong extra proof inventory")
    for category,folder,proofkeys in groups:
        for name,key in proofkeys.items():
            source=source_names.get(name,name)
            data=read(folder/(source+".json")); row=json.loads(data)
            check(digest(data)==extra_manifest["files"][source+".json"] and row["key"]==key
                and row["result"]["at"]==block and isinstance(row["result"]["proof"],list),"wrong extra proof")
            files[f"{category}-proofs/{name}.json"]=data
    return files,{"scope":"UNVERIFIED offline assembly; no finality or acceptance claim",
        "input_sha256":{name:digest(value) for name,value in files.items()}}


def entry_name(stage,height): return f"parent{height}" if stage=="parent" else f"block{height}"


def assemble_to(output,*args,**kwargs):
    files,report=assemble(*args,**kwargs)
    collector.write_new(Path(output),files,report)
    return report
