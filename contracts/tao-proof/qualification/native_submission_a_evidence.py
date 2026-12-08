# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline A submission evidence assembly and verification; never sends or signs.

A later actual justification is required. Inputs and RPC captures are not
proofs until the pinned finality, receipt and trie verifiers succeed. Publication
storage timestamp inherits the pinned-contract/runtime semantic assumption.
"""
import hashlib
import json
import tempfile
from pathlib import Path

import native_deployment_receipt as receipt
import native_deposit_outcome as outcome
import native_frontier_mapping as mapping
import native_publication_a_verify as publication
import native_settlement as native
import private_settlement as core
import retrospective_deposit_assemble as safe
import retrospective_deposit_bundle as deposits
import retrospective_deposit_collect as collector

STAGE_SHA="d9e3e4f993520cda546a21c0e81c540369c8e3deecd369b760e4855a1af273ca"
RAW_SHA="53bf735f54ac9a9e5c0d61ea983227fba84bc4c4cb1680c3c962e3ab7cded8ec"
BOUNDARY_SHA="a7b065cab5a4ce6a4cd2dbd7897b8ddf4dd877dc703d830a2ac236a406f9ec46"
PROOF_MANIFEST_SHA="9b4b00f52d14df9b3a74352281f221e3c92fb684799eadcc11953a4c2e637261"
TX="0x1c334a4f88b734becab7ee4a63d174763d0ad26f17bf492960e90ef6497c7180"
PARENT="0x9114b4b71f0be3a04448fa5193bad766d57d8cc2a0c1695e347b05a556fdd652"
BLOCK="0xe45491a645df908afbaedaadd3dd1a7c34300ee1a74907ce2971b54e9173a2da"
HEAD="30a4863e13381ff8407336332a784944791cb88ef47c2ed696607aee1c997378"
ROOT="4acbc47ebb5f2ffcabce9282fa05a87cef631a6749e8ebdc9edd45f6d886e8ea"
PREFIX="c2e312bac85759202426d13beabfdaac042bec83fc9619b53c59c2a64c65e8ec"
CALLDATA_SHA="53ab53ce9f7dc250f1f59eaf0748f8d94d9d8999aa955e4c629384ebc2f2b067"
SOLIDITY_SHA="a28142e1609a3e8796ca69d6addbfd6f211409c5486369ca4089920feb19324f"
PUBLICATION_ID="0x51dcbbd292c984294db15383980ad5cc429130c942ba1da63741254d00ab1d09"


def digest(data): return hashlib.sha256(data).hexdigest()
def encode(value): return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()


def boundary_keys():
    def mapping_slot(slot): return int.from_bytes(core.keccak((1).to_bytes(32,"big")+slot.to_bytes(32,"big")),"big")
    base=mapping_slot(17)
    result={f"boundary_{i}":core.evm_storage_key(outcome.VAULT,(base+i)%2**256) for i in range(6)}
    result["outbox_count"]=core.evm_storage_key(outcome.VAULT,mapping_slot(18))
    result["outbox_root"]=core.evm_storage_key(outcome.VAULT,mapping_slot(19))
    return result


def expected_slots():
    total=1_000_100_000
    return {0:core.evm_word(1),1:bytes.fromhex(HEAD),2:core.evm_word(7),3:core.evm_word(2),
        4:bytes.fromhex(PREFIX),5:core.evm_word(total | (total<<128)),6:None,7:None,8:None,
        9:bytes.fromhex(ROOT),10:core.evm_word(2)}


def expected_event():
    topic="0x"+core.keccak(text="HeadAccepted(uint64,bytes32,uint64,uint64,bytes32,bytes32,uint64,uint128)").hex()
    data=core.encode(["bytes32","uint64","uint64","bytes32","bytes32","uint64","uint128"],
        [bytes.fromhex(HEAD),7,0,bytes(32),bytes.fromhex(ROOT),2,1_000_100_000])
    return {"address":outcome.VAULT.lower(),"topics":[topic,"0x"+core.evm_word(1).hex()],"data":"0x"+data.hex()}


def _manifest(directory,expected):
    data=safe.read_no_symlinks(directory/"manifest.json")
    core.run.check(digest(data)==expected, "wrong pinned evidence manifest")
    return json.loads(data),data


def assemble(capture,evidence,stage,raw,boundary,proof_dir):
    """Snapshot pinned evidence; no RPC and no claim of authentication."""
    capture,evidence,stage,raw,boundary,proof_dir=map(Path,(capture,evidence,stage,raw,boundary,proof_dir))
    check=core.run.check
    sm,smb=_manifest(stage,STAGE_SHA); rm,rmb=_manifest(raw,RAW_SHA); bm,bmb=_manifest(boundary,BOUNDARY_SHA)
    pmbytes=safe.read_no_symlinks(proof_dir/"snapshot-manifest.json")
    check(digest(pmbytes)==PROOF_MANIFEST_SHA,"wrong proof manifest"); pm=json.loads(pmbytes)
    files={"capture.json":safe.read_no_symlinks(capture/"capture.json"),"export.bin":safe.read_no_symlinks(capture/"export.bin"),
        "manifest.json":safe.read_no_symlinks(evidence/"deployment.json"),
        "intent.json":safe.read_no_symlinks(evidence/"submission-a-intent.json"),
        "tx.json":safe.read_no_symlinks(evidence/"submission-a-tx.json"),
        "observation.json":safe.read_no_symlinks(evidence/"submission-a-observation.json")}
    for name,expect,size in (("expected",HEAD,873),("proof.solidity",SOLIDITY_SHA,356)):
        data=safe.read_no_symlinks(proof_dir/"inputs"/name)
        check(len(data)==size and digest(data)==expect and pm["inputs"][name]=={"size":size,"sha256":expect}, "wrong proof snapshot")
        files[name]=data
    meta=json.loads(files["capture.json"])
    check(meta["genesis"]==core.L1_GENESIS and type(meta["finalized_number"]) is int
        and meta["finalized_number"]>2414 and files["export.bin"], "later finality capture unavailable")
    check(digest(files["manifest.json"])==outcome.MANIFEST_SHA256, "wrong deployment manifest")
    keys=deposits._keys(); check(set(sm["stages"])=={"parent2414","block2414"}, "wrong stages")
    for prefix,stage_name,block in (("parent","parent2414",PARENT),("post","block2414",BLOCK)):
        entry=sm["stages"][stage_name]; check(entry["block"]==block and set(entry["files"])==set(keys),"bad stage")
        for name,key in keys.items():
            data=safe.read_no_symlinks(stage/stage_name/(name+".json")); row=json.loads(data)
            check(entry["files"][name]=={"key":key,"sha256":digest(data)} and row["key"]==key
                and row["result"]["at"]==block and isinstance(row["result"]["proof"],list),"bad stage proof")
            files[f"{prefix}-proofs/{name}.json"]=data
    entries=rm["files"]; byname={v["file"]:v for v in entries}
    names={"block2414-block.json","block2414-code.json","block2414-pending.json","block2414-receipts.json",
        "parent2414-code.json","parent2414-pending.json"}
    check(len(entries)==len(byname) and set(byname)==names,"bad receipt inventory")
    rawdata={name:safe.read_no_symlinks(raw/name) for name in names}
    check(all(digest(data)==byname[name]["sha256"] for name,data in rawdata.items()),"raw proof hash mismatch")
    tx_record=json.loads(files["tx.json"]); observed=json.loads(files["observation.json"])
    check(tx_record["hash"]==TX and observed["transaction_hash"]==TX,"wrong submission journal")
    block=json.loads(rawdata["block2414-block.json"])["result"]["block"]; header=block["header"]
    mapped=mapping.map_header(header,BLOCK,tx_record["receipt"]["blockHash"])
    check(mapped["number"]==2414 and mapped["substrate_parent"]==PARENT
        and mapped["transaction_hashes"]==[TX] and len(block["extrinsics"])==3,"wrong submission block")
    header_scale=mapping._pinned_encoder()(header)
    check("0x"+hashlib.blake2b(header_scale,digest_size=32).hexdigest()==BLOCK,"header changed")
    def rp(name,key,at):
        row=json.loads(rawdata[name]); check(row["key"]==key and row["result"]["at"]==at
            and isinstance(row["result"]["proof"],list),"bad receipt proof binding")
        return row["result"]
    ev={"export":"export.bin","finalized_hash":meta["finalized_head"],"block_hash":BLOCK,
        "header_scale":"0x"+header_scale.hex(),"extrinsic_index":2,"extrinsic_scale":block["extrinsics"][2],
        "transaction_hash":TX,"allowed_transaction_hashes":[TX],
        "receipt_proof":rp("block2414-receipts.json",receipt.REC_KEY,BLOCK),
        "parent_code_proof":rp("parent2414-code.json",receipt.CODE_KEY,PARENT),
        "target_code_proof":rp("block2414-code.json",receipt.CODE_KEY,BLOCK),
        "parent_pending_proof":rp("parent2414-pending.json",receipt.PENDING_KEY,PARENT),
        "target_pending_proof":rp("block2414-pending.json",receipt.PENDING_KEY,BLOCK)}
    files["receipt.json"]=encode(ev)
    bkeys=boundary_keys(); check(bm["block"]==BLOCK and bm["keys"]==bkeys
        and set(bm["files"])=={x+".json" for x in bkeys},"wrong boundary inventory")
    for name,key in bkeys.items():
        data=safe.read_no_symlinks(boundary/(name+".json")); row=json.loads(data)
        check(bm["files"][name+".json"]==digest(data) and row["key"]==key
            and row["result"]["at"]==BLOCK and isinstance(row["result"]["proof"],list), "bad boundary proof")
        files[f"boundary-proofs/{name}.json"]=data
    return files,{"scope":"UNVERIFIED retained capture; no finality or acceptance claim",
        "source_sha256":{"stage":digest(smb),"raw":digest(rmb),"boundary":digest(bmb),"proof":digest(pmbytes)},
        "input_sha256":{name:digest(data) for name,data in files.items()}}


def assemble_to(capture,evidence,stage,raw,boundary,proof_dir,output):
    """Persist a new unverified bundle without replacing any evidence."""
    files,report=assemble(capture,evidence,stage,raw,boundary,proof_dir)
    collector.write_new(output,files,report)
    return report


def check_state(before,after):
    """Apply fixed #205 root-state checks to separately proven values."""
    check=core.run.check
    for name in before:
        if name != "alith_account" and not (name.startswith("vault_slot_") and int(name[11:])<=10):
            check(before[name]==after[name], "unexpected submission state change")
    for index,value in expected_slots().items(): check(after[f"vault_slot_{index}"]==value, "wrong accepted vault slot")
    a=core.decode_account_info_v498(before["alith_account"]); b=core.decode_account_info_v498(after["alith_account"])
    check(a["nonce"]==5 and b["nonce"]==6 and all(a[k]==b[k] for k in
        ("consumers","providers","sufficients","reserved","frozen","flags")), "wrong signer account")


def check_receipt(result,claimed):
    check=core.run.check
    check(result["block_hash"]==BLOCK and result["parent_hash"]==PARENT and result["transaction_hash"]==TX
        and result["ethereum_block_hash"]==claimed["blockHash"] and result["ethereum_index"]==int(claimed["transactionIndex"],16)
        and result["substrate_index"]==2 and result["status"]==1 and result["logs"]==[expected_event()],"wrong authenticated receipt")
    logs=claimed["logs"]; check(len(logs)==1,"wrong journal logs")
    log=logs[0]; event={"address":log["address"].lower(),"topics":[x.lower() for x in log["topics"]],"data":log["data"].lower()}
    check(event==expected_event() and log.get("removed") is False and log["transactionHash"]==TX
        and log["blockHash"]==claimed["blockHash"] and int(log["blockNumber"],16)==2414
        and log["transactionIndex"]==claimed["transactionIndex"], "journal log mismatch")


def _snapshot_tree(directory,names):
    return {name:safe.read_no_symlinks(Path(directory)/name) for name in names}


def verify(acceptance_bundle, publication_bundle, deposit_bundle, chain_dir=native.RUN_DIR):
    """Direct offline verification, including A publication and deposit evidence."""
    keys=deposits._keys(); bkeys=boundary_keys()
    anames=["capture.json","export.bin","manifest.json","intent.json","tx.json","receipt.json","expected","proof.solidity"]
    anames += [f"{stage}-proofs/{name}.json" for stage in ("parent","post") for name in keys]
    anames += [f"boundary-proofs/{name}.json" for name in bkeys]
    dnames=["manifest.json","finality/capture.json","finality/export.bin"]
    dnames += [f"deposit-{i}-{kind}.json" for i in range(2) for kind in ("intent","tx")]
    dnames += [f"receipt-{i}.json" for i in range(2)]
    dnames += [f"{stage}-proofs/{name}.json" for stage in ("parent","first","second-parent","post") for name in keys]
    pnames=["finality/capture.json","finality/export.bin","publication.json","intent.json","tx.json","receipt.json","deposit-input.bcs"]
    pnames += [f"{stage}-proofs/{name}.json" for stage in ("parent","post") for name in keys]
    pnames += [f"publication-proofs/{i}.json" for i in range(7)]
    aa=_snapshot_tree(acceptance_bundle,anames); pp=_snapshot_tree(publication_bundle,pnames); dd=_snapshot_tree(deposit_bundle,dnames)
    pins={"frontier-receipt-f48e25c":receipt.RECEIPT_BIN_SHA256,
        "subtensor-grandpa-finality-qualification":core.GRANDPA_VERIFY_SHA256,
        "alias_absence-6a0dbff":core.ALIAS_VERIFY_SHA256,"read_proof":core.TRIE_VERIFY_SHA256,
        "read_proof_optional":core.OPTIONAL_TRIE_VERIFY_SHA256}
    binaries={name:safe.read_no_symlinks(Path(chain_dir)/"verifier-binaries"/name) for name in pins}
    check=core.run.check
    check(all(digest(binaries[name]) == expected for name,expected in pins.items()), "wrong pinned verifier bytes")
    check(digest(aa["manifest.json"])==outcome.MANIFEST_SHA256 and digest(aa["expected"])==HEAD
        and len(aa["expected"])==873 and digest(aa["proof.solidity"])==SOLIDITY_SHA
        and len(aa["proof.solidity"])==356, "wrong pinned public or proof")
    meta=json.loads(aa["capture.json"]); ev=json.loads(aa["receipt.json"])
    check(meta["genesis"]==core.L1_GENESIS and type(meta["finalized_number"]) is int
        and meta["finalized_number"]>2414 and ev["finalized_hash"]==meta["finalized_head"]
        and ev["block_hash"]==BLOCK and ev["transaction_hash"]==TX
        and ev["allowed_transaction_hashes"]==[TX] and ev["extrinsic_index"]==2,
        "wrong finality/receipt target")
    dep=json.loads(aa["manifest.json"])
    prepared=core.prepare_submission(dep,aa["expected"],aa["proof.solidity"])
    calldata=bytes.fromhex(prepared["submit_calldata"][2:]); st=prepared["statement"]
    check(prepared["publication_id"]==PUBLICATION_ID and digest(calldata)==CALLDATA_SHA
        and len(calldata)==1732 and calldata[:4]==bytes.fromhex("18b4d61d")
        and st["height"]==1 and st["epoch"]==7 and st["post_version"]==2
        and core.byte32(st["post_state_root"])==bytes.fromhex(ROOT)
        and st["new"]["deposits_count"]==2 and core.byte32(st["new"]["deposits_digest"])==bytes.fromhex(PREFIX)
        and st["new"]["supply"]==st["new"]["deposits_cumulative"]==1_000_100_000,
        "wrong submission payload")
    txhash=native.verify_signed_deposit_intent(aa["intent.json"],signer=core.run.ALITH.address,chain_id=42,
        nonce=5,inbox=outcome.VAULT,value=0,calldata=calldata,gas_price=20_000_000_000,gas=10_000_000)
    check(txhash==TX,"wrong signed transaction")
    journal=json.loads(aa["tx.json"]); tx=journal["transaction"]; claimed=journal["receipt"]
    check(journal["hash"]==tx["hash"]==claimed["transactionHash"]==TX
        and tx["from"].lower()==claimed["from"].lower()==core.run.ALITH.address.lower()
        and tx["to"].lower()==claimed["to"].lower()==outcome.VAULT.lower()
        and int(tx["chainId"],16)==42 and int(tx["nonce"],16)==5 and int(tx["value"],16)==0
        and tx["input"].lower()=="0x"+calldata.hex() and int(claimed["status"],16)==1
        and tx["blockHash"]==claimed["blockHash"] and int(tx["blockNumber"],16)==int(claimed["blockNumber"],16)==2414
        and tx["transactionIndex"]==claimed["transactionIndex"],"submission journal mismatch")
    with tempfile.TemporaryDirectory(prefix="ranvier-accepted-a-") as tmp:
        scratch=Path(tmp); (scratch/"verifier-binaries").mkdir()
        for name,data in binaries.items(): (scratch/"verifier-binaries"/name).write_bytes(data)
        def materialize(name,data):
            folder=scratch/name; folder.mkdir()
            for rel,value in data.items():
                path=folder/rel; path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(value)
            return folder
        pubdir=materialize("publication",pp); depdir=materialize("deposits",dd); acdir=materialize("acceptance",aa)
        pub=publication.verify(pubdir,depdir,scratch)
        check(pub["publication_id"]==PUBLICATION_ID and pub["publication"]["ordered_inputs"].removeprefix("0x")==st["ordered_inputs"].removeprefix("0x"),
            "authenticated publication mismatch")
        capture=(aa["capture.json"],aa["export.bin"])
        pub_ancestor=core.verify_ancestor(scratch,scratch,pub["block"],outcome.VAULT,
            pubdir/"post-proofs/vault_alias.json",pubdir/"post-proofs/runtime.json",capture)
        check(pub_ancestor["finalized_hash"]==meta["finalized_head"] and pub_ancestor["ancestor"]["block_number"]<2413,
            "publication not ancestor of submission")
        result,_=receipt.verify_snapshot(binaries["frontier-receipt-f48e25c"],ev,aa["export.bin"])
        check_receipt(result,claimed)
        heights=[int(json.loads(dd[f"deposit-{i}-tx.json"])["receipt"]["blockNumber"],16) for i in range(2)]
        ancestry=[]; values=[]
        for stage,block in (("parent",PARENT),("post",BLOCK)):
            folder=acdir/(stage+"-proofs")
            result_ancestor=core.verify_ancestor(scratch,scratch,block,outcome.VAULT,folder/"vault_alias.json",folder/"runtime.json",capture)
            check(result_ancestor["finalized_hash"]==meta["finalized_head"] and result_ancestor["ancestor"]["block_hash"]==block,
                "submission ancestry mismatch")
            ancestor=result_ancestor["ancestor"]; ancestry.append(ancestor)
            values.append({name:core.optional_proved(scratch,ancestor["state_root"],block,key,folder/(name+".json"))[0]
                for name,key in keys.items()})
        check([x["block_number"] for x in ancestry]==[2413,2414]
            and result["parent_state_root"]==ancestry[0]["state_root"] and result["state_root"]==ancestry[1]["state_root"],
            "wrong submission parent/root")
        deposits._check_state(values[0],2,heights,dep)
        deposit_snapshot=pub["deposit_post"]["value_sha256"]
        check(all((None if value is None else digest(value)) == deposit_snapshot[name]
            for name,value in values[0].items() if name != "alith_account"),
            "submission parent differs from authenticated deposit state")
        check_state(values[0],values[1])
        total=1_000_100_000
        wanted=[core.evm_word(2),bytes.fromhex(PREFIX),core.evm_word(total|(total<<128)),None,None,None,None,None]
        actual=[]
        for name,key in bkeys.items():
            actual.append(core.optional_proved(scratch,ancestry[1]["state_root"],BLOCK,key,acdir/"boundary-proofs"/(name+".json"))[0])
        check(actual==wanted,"wrong boundary or outbox mapping")
        snapshot=deposits._post_snapshot(keys,values[1],ancestry[1],BLOCK)
    boundary={"deposits_count":2,"deposits_digest":PREFIX,"deposits_cumulative":1_000_100_000,
        "supply":1_000_100_000,"issued_withdrawals":0,"issued_deposit_refunds":0,
        "fee_account_transferred":0,"escrow_deposited":0,"escrow_refunded":0}
    return {"scope":"authenticated A acceptance under pinned runtime/contract semantics; not B authorization",
        "timestamp_assumption":pub["timestamp_assumption"],"accepted_head":"0x"+HEAD,"accepted_root":"0x"+ROOT,
        "accepted_version":2,"accepted_boundary":boundary,"post_snapshot":snapshot,
        "proof_snapshot":{"public_sha256":HEAD,"solidity_sha256":SOLIDITY_SHA,"calldata_sha256":CALLDATA_SHA},
        "publication_id":PUBLICATION_ID,"transaction_hash":TX,
        "input_sha256":{name:digest(data) for name,data in aa.items()},"verifier_sha256":pins}
