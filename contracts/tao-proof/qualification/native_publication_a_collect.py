# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only A publication bundle collection, NOT a proof or qualification.

Requires already existing A intent, tx and observation plus a later capture.
No signing, sending or proving. The offline verifier must authenticate all inputs.
"""
import argparse
import hashlib
import json
from pathlib import Path

import native_deployment_receipt as receipt
import native_deposit_outcome as outcome
import native_frontier_mapping as mapping
import native_publication_a_preliminary as pre
import native_settlement as native
import private_settlement as core
import retrospective_deposit_bundle as deposits
import retrospective_deposit_collect as collector


def collect(node,capture,evidence,deposit_bundle):
    """Snapshot existing inputs once, then collect read-only proofs into memory."""
    capture,evidence,deposit_bundle=map(Path,(capture,evidence,deposit_bundle))
    source={"capture.json":(capture/"capture.json").read_bytes(),
        "export.bin":(capture/"export.bin").read_bytes()}
    for kind in ("intent","tx","observation"):
        source[f"publication-a-{kind}.json"]=(evidence/f"publication-a-{kind}.json").read_bytes()
    for i in range(2): source[f"deposit-{i}-tx.json"]=(deposit_bundle/f"deposit-{i}-tx.json").read_bytes()
    check=core.run.check
    meta=json.loads(source["capture.json"]); target=meta["finalized_head"]
    check(meta["genesis"] == core.L1_GENESIS and type(meta["finalized_number"]) is int
        and isinstance(target,str) and target.startswith("0x") and len(target)==66 and source["export.bin"],
        "invalid finality capture")
    payload,_,_=core.deposit_input([(core.OWNER,outcome.ALITH_ACCOUNT,100_000),
        (core.SPONSOR,outcome.ALITH_ACCOUNT,1_000_000_000)])
    ordered=hashlib.sha3_256(payload).digest()
    txhash=pre.check_journal(source["publication-a-intent.json"],ordered)
    journal=json.loads(source["publication-a-tx.json"])
    observation=json.loads(source["publication-a-observation.json"])
    check(observation["result"] == journal and journal["hash"] == txhash
        and observation["ordered_inputs"].lower() == "0x"+ordered.hex(), "publication journal/observation mismatch")
    tx=node.rpc("eth_getTransactionByHash",txhash); observed=node.rpc("eth_getTransactionReceipt",txhash)
    check(tx == journal["transaction"] and observed == journal["receipt"]
        and observed["transactionHash"] == txhash and int(observed["status"],16)==1
        and observed["logs"] == [], "publication RPC observation mismatch")
    height=int(observed["blockNumber"],16)
    check(height > 1 and height <= meta["finalized_number"], "finality capture too early")
    evm_block=node.rpc("eth_getBlockByHash",observed["blockHash"],False)
    check(evm_block == observation["block"] and int(evm_block["number"],16) == height,
        "publication block observation mismatch")
    timestamp=int(evm_block["timestamp"],16)
    publication={"chain_id":42,"inbox":outcome.INBOX,"ordered_inputs":"0x"+ordered.hex(),
        "input_count":2,"predecessor":"0x"+"00"*32,"epoch":core.EPOCH,"mode":0,
        "visible_count":2,"eligible_count":2,"height":height,"timestamp":timestamp,
        "cutoff":height-core.MATURITY}
    block=node.rpc("chain_getBlockHash",height); body=node.rpc("chain_getBlock",block)["block"]
    header=body["header"]; parent=header["parentHash"]
    mapped=mapping.map_header(header,block,observed["blockHash"])
    check(mapped["number"] == height and mapped["transaction_hashes"] == [txhash]
        and mapped == observation["substrate_mapping"] and parent.lower() == observation["substrate_parent"].lower(),
        "publication block mapping mismatch")
    header_bytes=mapping._pinned_encoder()(header)
    check("0x"+hashlib.blake2b(header_bytes,digest_size=32).hexdigest() == block.lower(), "header changed")
    check(len(body["extrinsics"]) == 3, "unsupported publication block shape")
    heights=[int(json.loads(source[f"deposit-{i}-tx.json"])["receipt"]["blockNumber"],16) for i in range(2)]
    words=core.publication_words(publication)
    candidate=pre.candidate(publication,ordered,heights,bytes(32),[None if w==bytes(32) else w for w in words])
    pubid=candidate["publication_id"]
    check(observation["publication_id"].lower() == pubid
        and observation["storage_keys"] == candidate["storage_keys"]
        and observation["storage_words"] == ["0x"+w.hex() for w in words],
        "publication storage observation mismatch")
    files={"finality/capture.json":source["capture.json"],"finality/export.bin":source["export.bin"],
        "intent.json":source["publication-a-intent.json"],"tx.json":source["publication-a-tx.json"],
        "source-observation.json":source["publication-a-observation.json"],
        "publication.json":collector.encoded(publication),"deposit-input.bcs":payload}
    ev={"export":"finality/export.bin","finalized_hash":target,"block_hash":block,
        "header_scale":"0x"+header_bytes.hex(),"extrinsic_index":2,"extrinsic_scale":body["extrinsics"][2],
        "transaction_hash":txhash,"allowed_transaction_hashes":[txhash],
        "receipt_proof":collector.proof(node,receipt.REC_KEY,block)["result"],
        "parent_code_proof":collector.proof(node,receipt.CODE_KEY,parent)["result"],
        "target_code_proof":collector.proof(node,receipt.CODE_KEY,block)["result"],
        "parent_pending_proof":collector.proof(node,receipt.PENDING_KEY,parent)["result"],
        "target_pending_proof":collector.proof(node,receipt.PENDING_KEY,block)["result"]}
    files["receipt.json"]=collector.encoded(ev)
    for stage,at in (("parent",parent),("post",block)):
        for name,key in deposits._keys().items():
            files[f"{stage}-proofs/{name}.json"]=collector.encoded(collector.proof(node,key,at))
    for i,key in enumerate(core.inbox_publication_keys(outcome.INBOX,pubid)):
        files[f"publication-proofs/{i}.json"]=collector.encoded(collector.proof(node,key,block))
    return files,{"scope":"UNVERIFIED capture; no finality, proof or authority claim",
        "publication_id_claim":pubid,"block_claim":block,"parent_claim":parent,
        "source_sha256":{name:collector.digest(data) for name,data in source.items()},
        "bundle_sha256":{name:collector.digest(data) for name,data in files.items()}}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture",type=Path); parser.add_argument("deposit_bundle",type=Path); parser.add_argument("output",type=Path)
    args=parser.parse_args()
    core.run.check(not args.output.is_symlink(), "output is a symlink")
    capture,deposit_bundle,output=map(native.in_run,(args.capture,args.deposit_bundle,args.output))
    core.run.check(not output.exists(),"output exists")
    module,live=native.load_pinned_runner()
    node=native.CheckedNode(module,live,native.RUN_DIR,native.DEPOSIT_EVIDENCE)
    files,report=collect(node,capture,native.DEPOSIT_EVIDENCE,deposit_bundle)
    collector.write_new(output,files,report)
    print(json.dumps(report,indent=2))

if __name__ == "__main__": main()
