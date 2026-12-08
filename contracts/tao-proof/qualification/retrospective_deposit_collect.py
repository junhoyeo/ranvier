# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Collect unverified #205 retrospective evidence; never sign or send.

The supplied finalized capture must extend beyond both inclusion blocks. RPC
observations and this collector's output are NOT proof. Run the offline bundle
verifier separately; this program does not authorize or qualify deposits.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path

import native_deployment_receipt as receipt
import native_deposit_outcome as outcome
import native_settlement as native
import private_settlement as core
import native_frontier_mapping as mapping
import retrospective_deposit_bundle as bundle


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value,indent=2,sort_keys=True)+"\n").encode()


def proof(node, key, block):
    row = node.rpc("state_getReadProof",[key],block)
    core.run.check(isinstance(row,dict) and row.get("at") == block
        and isinstance(row.get("proof"),list), "bad proof response")
    return {"key":key,"result":row}


def collect(node, capture, evidence, manifest):
    """Build an in-memory unverified bundle from already existing journals.

    The caller supplies a checked node. Every node call here is read-only. This
    does not check GRANDPA, trie proofs or authenticate receipt/state claims.
    """
    check=core.run.check
    capture,evidence,manifest=Path(capture),Path(evidence),Path(manifest)
    files={"manifest.json":manifest.read_bytes(),
        "finality/capture.json":(capture/"capture.json").read_bytes(),
        "finality/export.bin":(capture/"export.bin").read_bytes()}
    for i in range(2):
        for kind in ("intent","tx"):
            name=f"deposit-{i}-{kind}.json"
            files[name]=(evidence/name).read_bytes()
    check(digest(files["manifest.json"]) == outcome.MANIFEST_SHA256, "wrong deployment manifest")
    meta=json.loads(files["finality/capture.json"])
    check(meta["genesis"] == core.L1_GENESIS, "wrong capture genesis")
    target=meta["finalized_head"]
    check(isinstance(target,str) and len(target) == 66 and target.startswith("0x")
        and type(meta["finalized_number"]) is int and files["finality/export.bin"], "invalid finality capture")
    transactions=[]
    for i,(receiver,amount) in enumerate(((core.OWNER,100_000),(core.SPONSOR,1_000_000_000))):
        intent=files[f"deposit-{i}-intent.json"]
        txhash=native.verify_signed_deposit_intent(intent,signer=core.run.ALITH.address,
            chain_id=42,nonce=2+i,inbox=outcome.INBOX,value=amount*core.WEI_PER_RAO,
            calldata=bytes.fromhex(core.run.data("append(bytes32)",receiver)[2:]),
            gas_price=20_000_000_000,gas=10_000_000)
        journal=json.loads(files[f"deposit-{i}-tx.json"])
        check(journal["hash"] == txhash, "journal hash mismatch")
        transactions.append((txhash,journal))
    blocks=[]
    for index,(txhash,journal) in enumerate(transactions):
        transaction=node.rpc("eth_getTransactionByHash",txhash)
        observed=node.rpc("eth_getTransactionReceipt",txhash)
        check(transaction == journal["transaction"] and observed == journal["receipt"]
            and observed["transactionHash"] == txhash, "journal and RPC observations differ")
        height=int(observed["blockNumber"],16)
        check(height > 1 and height <= meta["finalized_number"], "capture does not cover deposit height")
        block=node.rpc("chain_getBlockHash",height)
        body=node.rpc("chain_getBlock",block)["block"]
        header=body["header"]
        link=mapping.map_header(header,block,observed["blockHash"])
        check(link["number"] == height and link["transaction_hashes"] == [txhash],
            "wrong block height or unsupported transaction list")
        header_bytes=mapping._pinned_encoder()(header)
        check("0x"+hashlib.blake2b(header_bytes,digest_size=32).hexdigest() == block.lower(),
            "encoded header changed")
        extrinsics=body["extrinsics"]
        check(len(extrinsics) == 3, "unsupported block body shape")
        parent=header["parentHash"]
        ev={"export":"finality/export.bin", "finalized_hash":target,"block_hash":block,
            "header_scale":"0x"+header_bytes.hex(),"extrinsic_index":2,"extrinsic_scale":extrinsics[2],
            "transaction_hash":txhash,"allowed_transaction_hashes":[txhash],
            "receipt_proof":proof(node,receipt.REC_KEY,block)["result"],
            "parent_code_proof":proof(node,receipt.CODE_KEY,parent)["result"],
            "target_code_proof":proof(node,receipt.CODE_KEY,block)["result"],
            "parent_pending_proof":proof(node,receipt.PENDING_KEY,parent)["result"],
            "target_pending_proof":proof(node,receipt.PENDING_KEY,block)["result"]}
        files[f"receipt-{index}.json"]=encoded(ev)
        blocks.append((block,parent,height))
    check(blocks[0][0] != blocks[1][0] and blocks[0][2] < blocks[1][2], "deposits not in distinct ordered blocks")
    stages={"parent":blocks[0][1],"first":blocks[0][0],
        "second-parent":blocks[1][1],"post":blocks[1][0]}
    for stage,block in stages.items():
        for name,key in bundle._keys().items():
            files[f"{stage}-proofs/{name}.json"]=encoded(proof(node,key,block))
    return files,{"scope":"UNVERIFIED RPC capture; not finality, qualification, or authorization",
        "finalized_hash_claim":target,"blocks":stages,
        "input_sha256":{name:digest(data) for name,data in files.items()}}


def sync_directory(path):
    fd=os.open(path,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def write_new(output,files,report):
    """Durably create new evidence; failures leave partial, unverified files."""
    output=Path(output)
    core.run.check(not output.is_symlink(), "output is a symlink")
    output.mkdir(parents=False,exist_ok=False)
    sync_directory(output.parent)
    folders={output}
    for name,data in files.items():
        path=output/name
        core.run.check(not path.parent.is_symlink(), "evidence directory is a symlink")
        if path.parent != output and not path.parent.exists():
            path.parent.mkdir(exist_ok=False)
            sync_directory(output)
        folders.add(path.parent)
        fd=os.open(path,os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    for folder in folders: sync_directory(folder)
    path=output/"capture-summary.json"
    fd=os.open(path,os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(encoded(report))
        f.flush()
        os.fsync(f.fileno())
    sync_directory(output)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture",type=Path,help="existing later finality capture under the pinned run")
    parser.add_argument("output",type=Path,help="new bundle directory under the pinned run")
    args=parser.parse_args()
    core.run.check(not args.output.is_symlink(),"output is a symlink")
    capture,output=native.in_run(args.capture),native.in_run(args.output)
    core.run.check(not output.exists(),"output exists")
    module,live=native.load_pinned_runner()
    node=native.CheckedNode(module,live,native.RUN_DIR,native.DEPOSIT_EVIDENCE)
    files,report=collect(node,capture,native.DEPOSIT_EVIDENCE,native.DEPOSIT_EVIDENCE/"deployment.json")
    write_new(output,files,report)
    print(json.dumps(report,indent=2))

if __name__ == "__main__": main()
