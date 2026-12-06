# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Assemble retained B publication captures offline, never signs or sends.

Outputs are unverified RPC data. A direct verifier must authenticate the later
justification, inclusion/state and capability expiry before any proof or use.
"""
import hashlib
import json
from pathlib import Path

import native_deployment_receipt as receipt
import native_frontier_mapping as mapping
import native_publication_b as b
import native_publication_b_evidence as be
import native_settlement as native
import native_submission_a_evidence as accepted_a
import private_settlement as core
import retrospective_deposit_assemble as safe
import retrospective_deposit_bundle as deposits
import retrospective_deposit_collect as collector

STAGE_SHA="ad1166a71d9e89a5d1ca2f29c321b93d16ff83bfc89e8e4f8e8010e22f610018"
RAW_SHA="0c0d139fa1c853d208bc01880118478e6f7e0d110929a83735d21d923f38c981"
MAPPING_SHA="7a58fa7de52e8d8007f6105189fd37cd71e6060ae10a56fcbccc4be46be2e15b"


def _manifest(path,pin):
    data=safe.read_no_symlinks(path/"manifest.json")
    core.run.check(hashlib.sha256(data).hexdigest()==pin,"wrong pinned B source manifest")
    return json.loads(data),data


def assemble(capture,evidence,stage,raw,mapping_dir,a_bundle,pub_a_bundle,deposit_bundle,chain_dir=native.RUN_DIR):
    capture,evidence,stage,raw,mapping_dir,deposit_bundle=map(Path,(capture,evidence,stage,raw,mapping_dir,deposit_bundle))
    check=core.run.check
    sm,smb=_manifest(stage,STAGE_SHA); rm,rmb=_manifest(raw,RAW_SHA); mm,mmb=_manifest(mapping_dir,MAPPING_SHA)
    source={"capture.json":safe.read_no_symlinks(capture/"capture.json"),"export.bin":safe.read_no_symlinks(capture/"export.bin"),
        "intent.json":safe.read_no_symlinks(evidence/"publication-b-intent.json"),
        "tx.json":safe.read_no_symlinks(evidence/"publication-b-tx.json"),
        "observation.json":safe.read_no_symlinks(evidence/"publication-b-observation.json"),
        "transactions.bcs":safe.read_no_symlinks(b.B_TRANSACTIONS)}
    for i in range(2):source[f"deposit-{i}-tx.json"]=safe.read_no_symlinks(deposit_bundle/f"deposit-{i}-tx.json")
    be.check_fixture(source["transactions.bcs"])
    meta=json.loads(source["capture.json"])
    check(meta["genesis"]==core.L1_GENESIS and type(meta["finalized_number"]) is int
        and meta["finalized_number"]>be.OBSERVED_HEIGHT and source["export.bin"],"later finality export unavailable")
    a_result=accepted_a.verify(a_bundle,pub_a_bundle,deposit_bundle,chain_dir)
    check(core.byte32(a_result["accepted_head"])==b.A_HEAD and core.byte32(a_result["accepted_root"])==b.A_ROOT
        and a_result["accepted_version"]==2,"wrong A acceptance")
    payload=core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",b.APPROVED_B_ORDERED,2,b.A_HEAD,7,0)
    txhash=native.verify_signed_deposit_intent(source["intent.json"],signer=core.run.ALITH.address,
        chain_id=42,nonce=6,inbox=native.DEPOSIT_INBOX,value=0,calldata=bytes.fromhex(payload[2:]),
        gas_price=20_000_000_000,gas=10_000_000)
    journal=json.loads(source["tx.json"]); obs=json.loads(source["observation.json"])
    check(txhash==be.OBSERVED_TX==journal["hash"] and obs["result"]==journal,"wrong B journal/observation")
    check(int(journal["receipt"]["blockNumber"],16)==be.OBSERVED_HEIGHT
        and int(journal["receipt"]["status"],16)==1 and journal["receipt"]["logs"]==[],"wrong receipt claim")
    heights=[int(json.loads(source[f"deposit-{i}-tx.json"])["receipt"]["blockNumber"],16) for i in range(2)]
    slots=[bytes.fromhex(x.removeprefix("0x")) for x in obs["storage_words"]]
    p,pubid,pubkeys=be.candidate(be.OBSERVED_HEIGHT,be.OBSERVED_TIMESTAMP,b.APPROVED_B_ORDERED,b.A_HEAD,heights,
        [None if word==bytes(32) else word for word in slots])
    be.check_observed(p["height"],p["timestamp"],pubid)
    check(obs["publication_id"]==pubid and obs["storage_keys"]==pubkeys
        and int(obs["ethereum_block"]["timestamp"],16)==be.OBSERVED_TIMESTAMP,"wrong B observation")
    files={"finality/capture.json":source["capture.json"],"finality/export.bin":source["export.bin"],
        "intent.json":source["intent.json"],"tx.json":source["tx.json"],"source-observation.json":source["observation.json"],
        "transactions.bcs":source["transactions.bcs"],"publication.json":collector.encoded(p)}
    keys=deposits._keys(); stages={"parent":("parent2637",be.OBSERVED_PARENT),"post":("block2637",be.OBSERVED_BLOCK)}
    check(set(sm["stages"])=={v[0] for v in stages.values()},"wrong B stages")
    for stage_name,(src,block_hash) in stages.items():
        row=sm["stages"][src]; check(row["block"]==block_hash and set(row["files"])==set(keys),"wrong B stage")
        for name,key in keys.items():
            data=safe.read_no_symlinks(stage/src/(name+".json")); proof=json.loads(data)
            check(row["files"][name]=={"key":key,"sha256":collector.digest(data)}
                and proof["key"]==key and proof["result"]["at"]==block_hash
                and isinstance(proof["result"]["proof"],list),"wrong B stage proof")
            files[f"{stage_name}-proofs/{name}.json"]=data
    entries=rm["files"]; byname={entry["file"]:entry for entry in entries}
    names={"block2637-block.json","block2637-code.json","block2637-pending.json","block2637-receipts.json",
        "parent2637-code.json","parent2637-pending.json"}
    check(len(entries)==len(byname) and set(byname)==names,"wrong B receipt inventory")
    rawdata={name:safe.read_no_symlinks(raw/name) for name in names}
    check(all(collector.digest(data)==byname[name]["sha256"] for name,data in rawdata.items()),"B raw proof hash mismatch")
    block=json.loads(rawdata["block2637-block.json"])["result"]["block"]; header=block["header"]
    mapped=mapping.map_header(header,be.OBSERVED_BLOCK,journal["receipt"]["blockHash"])
    check(mapped==obs["substrate_mapping"] and mapped["substrate_parent"]==be.OBSERVED_PARENT
        and mapped["transaction_hashes"]==[txhash] and len(block["extrinsics"])==3,"wrong B Frontier block")
    scale=mapping._pinned_encoder()(header)
    check("0x"+hashlib.blake2b(scale,digest_size=32).hexdigest()==be.OBSERVED_BLOCK,"B header changed")
    def rp(name,key,at):
        row=json.loads(rawdata[name]); check(row["key"]==key and row["result"]["at"]==at
            and isinstance(row["result"]["proof"],list),"wrong B receipt proof binding")
        return row["result"]
    files["receipt.json"]=collector.encoded({"export":"finality/export.bin","finalized_hash":meta["finalized_head"],
        "block_hash":be.OBSERVED_BLOCK,"header_scale":"0x"+scale.hex(),"extrinsic_index":2,
        "extrinsic_scale":block["extrinsics"][2],"transaction_hash":txhash,"allowed_transaction_hashes":[txhash],
        "receipt_proof":rp("block2637-receipts.json",receipt.REC_KEY,be.OBSERVED_BLOCK),
        "parent_code_proof":rp("parent2637-code.json",receipt.CODE_KEY,be.OBSERVED_PARENT),
        "target_code_proof":rp("block2637-code.json",receipt.CODE_KEY,be.OBSERVED_BLOCK),
        "parent_pending_proof":rp("parent2637-pending.json",receipt.PENDING_KEY,be.OBSERVED_PARENT),
        "target_pending_proof":rp("block2637-pending.json",receipt.PENDING_KEY,be.OBSERVED_BLOCK)})
    check(mm["block"]==be.OBSERVED_BLOCK and mm["publication_id"]==pubid
        and set(mm["files"])=={f"slot-{i}.json" for i in range(7)},"wrong B mapping inventory")
    for i,key in enumerate(pubkeys):
        name=f"slot-{i}.json"; data=safe.read_no_symlinks(mapping_dir/name); row=json.loads(data)
        check(collector.digest(data)==mm["files"][name] and row["key"]==key and row["result"]["at"]==be.OBSERVED_BLOCK
            and isinstance(row["result"]["proof"],list),"wrong B mapping proof")
        files[f"publication-proofs/{i}.json"]=data
    return files,{"scope":"UNVERIFIED offline B capture, not finality or capability validity",
        "source_manifest_sha256":{"stage":collector.digest(smb),"raw":collector.digest(rmb),"mapping":collector.digest(mmb)},
        "source_sha256":{name:collector.digest(data) for name,data in source.items()},
        "bundle_sha256":{name:collector.digest(data) for name,data in files.items()}}


def assemble_to(capture,evidence,stage,raw,mapping_dir,a_bundle,pub_a_bundle,deposit_bundle,output,chain_dir=native.RUN_DIR):
    files,report=assemble(capture,evidence,stage,raw,mapping_dir,a_bundle,pub_a_bundle,deposit_bundle,chain_dir)
    collector.write_new(output,files,report)
    return report
