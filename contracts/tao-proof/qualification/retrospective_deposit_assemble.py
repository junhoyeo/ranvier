# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Assemble retained #205 raw captures offline; never signs, sends or qualifies.

No RPC calls are made. Manifests and RPC observations are untrusted; only the
separate retrospective verifier can authenticate finality, receipts and state.
"""
import argparse
import hashlib
import json
import os
import stat
from pathlib import Path

import native_deployment_receipt as receipt
import native_deposit_outcome as outcome
import native_frontier_mapping as mapping
import native_settlement as native
import private_settlement as core
import retrospective_deposit_bundle as bundle
import retrospective_deposit_collect as collector


STAGE_MANIFEST_SHA256 = "4420b0c96b9dd0f74000d0a4dccf1cbcad66d787969e442be82577875eeeaa19"
RAW_MANIFEST_SHA256 = "44f33c39bd031833d8303442f90fb8c2864d6998856a82efd24e178dd0e00502"


def digest(data): return hashlib.sha256(data).hexdigest()
def encode(value): return (json.dumps(value,indent=2,sort_keys=True)+"\n").encode()


def read_no_symlinks(path):
    """Open each path component relative to its checked directory descriptor."""
    parts=Path(os.path.abspath(path)).parts
    fd=os.open(parts[0],os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[1:-1]:
            next_fd=os.open(part,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd); fd=next_fd
        file_fd=os.open(parts[-1],os.O_RDONLY | os.O_NOFOLLOW,dir_fd=fd)
        with os.fdopen(file_fd,"rb") as f:
            core.run.check(stat.S_ISREG(os.fstat(f.fileno()).st_mode), "input is not a regular file")
            return f.read()
    finally:
        os.close(fd)


def assemble(capture, evidence, stages, raw):
    """Return snapshotted bundle files and unverified source hashes, no writes."""
    capture,evidence,stages,raw=map(Path,(capture,evidence,stages,raw))
    check=core.run.check
    stage_manifest_bytes=read_no_symlinks(stages/"manifest.json")
    raw_manifest_bytes=read_no_symlinks(raw/"manifest.json")
    check(digest(stage_manifest_bytes) == STAGE_MANIFEST_SHA256, "wrong pinned stage manifest")
    check(digest(raw_manifest_bytes) == RAW_MANIFEST_SHA256, "wrong pinned raw manifest")
    stage_manifest=json.loads(stage_manifest_bytes); raw_manifest=json.loads(raw_manifest_bytes)
    files={"manifest.json":read_no_symlinks(evidence/"deployment.json"),
        "finality/capture.json":read_no_symlinks(capture/"capture.json"),
        "finality/export.bin":read_no_symlinks(capture/"export.bin")}
    for i in range(2):
        for kind in ("intent","tx"):
            name=f"deposit-{i}-{kind}.json"; files[name]=read_no_symlinks(evidence/name)
    observation_bytes=[read_no_symlinks(evidence/f"deposit-{i}-observation.json") for i in range(2)]
    observations=[json.loads(data) for data in observation_bytes]
    check(digest(files["manifest.json"]) == outcome.MANIFEST_SHA256, "wrong deployment manifest")
    meta=json.loads(files["finality/capture.json"])
    check(meta["genesis"] == core.L1_GENESIS and type(meta["finalized_number"]) is int
        and files["finality/export.bin"], "bad capture metadata or export")
    target=meta["finalized_head"]
    check(isinstance(target,str) and target.startswith("0x") and len(target)==66, "invalid finality target")
    keys=bundle._keys(); heights=[]; blocks=[]; txhashes=[]
    for i,(receiver,amount) in enumerate(((core.OWNER,100_000),(core.SPONSOR,1_000_000_000))):
        txhash=native.verify_signed_deposit_intent(files[f"deposit-{i}-intent.json"],
            signer=core.run.ALITH.address,chain_id=42,nonce=2+i,inbox=outcome.INBOX,
            value=amount*core.WEI_PER_RAO,calldata=bytes.fromhex(core.run.data("append(bytes32)",receiver)[2:]),
            gas_price=20_000_000_000,gas=10_000_000)
        journal=json.loads(files[f"deposit-{i}-tx.json"]); obs=observations[i]
        check(obs["index"] == i and obs["result"] == journal and journal["hash"] == txhash,
            "observation and journal mismatch")
        height=int(journal["receipt"]["blockNumber"],16)
        check(height > 1 and height <= meta["finalized_number"], "finality capture too early")
        mapped=obs["substrate_mapping"]
        check(mapped["number"] == height and mapped["transaction_hashes"] == [txhash]
            and mapped["ethereum_hash"] == journal["receipt"]["blockHash"], "observation mapping mismatch")
        heights.append(height); blocks.append((mapped["substrate_hash"],mapped["substrate_parent"]))
        txhashes.append(txhash)
    check(heights[0] < heights[1] and blocks[0][0] != blocks[1][0], "wrong deposit order")
    stage_names={"parent":f"parent{heights[0]}","first":f"block{heights[0]}",
        "second-parent":f"parent{heights[1]}","post":f"block{heights[1]}"}
    stage_hashes={"parent":blocks[0][1],"first":blocks[0][0],
        "second-parent":blocks[1][1],"post":blocks[1][0]}
    check(set(stage_manifest["stages"]) == set(stage_names.values()), "stage inventory mismatch")
    for stage,source_name in stage_names.items():
        entry=stage_manifest["stages"][source_name]; block=stage_hashes[stage]
        check(entry["block"] == block and set(entry["files"]) == set(keys), "stage block or inventory mismatch")
        for name,key in keys.items():
            data=read_no_symlinks(stages/source_name/(name+".json")); row=json.loads(data)
            check(entry["files"][name] == {"key":key,"sha256":digest(data)}
                and row["key"] == key and row["result"]["at"] == block
                and isinstance(row["result"]["proof"],list), "stage proof mismatch")
            files[f"{stage}-proofs/{name}.json"]=data
    entries=raw_manifest["files"]
    check(isinstance(entries,list), "bad raw manifest")
    byname={entry["file"]:entry for entry in entries}
    required={f"block{h}-{kind}.json" for h in heights for kind in ("block","code","pending","receipts")}
    required |= {f"parent{h}-{kind}.json" for h in heights for kind in ("code","pending")}
    check(len(entries) == len(byname) and set(byname) == required, "raw proof inventory mismatch")
    raw_bytes={name:read_no_symlinks(raw/name) for name in required}
    for name,data in raw_bytes.items():
        check(digest(data) == byname[name]["sha256"], "raw proof hash mismatch")
    for i,height in enumerate(heights):
        block,parent=blocks[i]; txhash=txhashes[i]
        body=json.loads(raw_bytes[f"block{height}-block.json"])["result"]["block"]
        header=body["header"]; tx=json.loads(files[f"deposit-{i}-tx.json"])
        link=mapping.map_header(header,block,tx["receipt"]["blockHash"])
        check(link["number"] == height and link["substrate_parent"] == parent
            and link["transaction_hashes"] == [txhash], "captured block mapping mismatch")
        extrinsics=body["extrinsics"]
        check(len(extrinsics)==3, "unsupported block body")
        scale=mapping._pinned_encoder()(header)
        check("0x"+hashlib.blake2b(scale,digest_size=32).hexdigest()==block, "header changed")
        def read_proof(prefix,kind,key,at):
            name=f"{prefix}{height}-{kind}.json"; row=json.loads(raw_bytes[name])
            check(byname[name]["at"] == at and row["key"] == key and row["result"]["at"] == at
                and isinstance(row["result"]["proof"],list), "raw proof binding mismatch")
            return row["result"]
        ev={"export":"finality/export.bin","finalized_hash":target,"block_hash":block,
            "header_scale":"0x"+scale.hex(),"extrinsic_index":2,"extrinsic_scale":extrinsics[2],
            "transaction_hash":txhash,"allowed_transaction_hashes":[txhash],
            "receipt_proof":read_proof("block","receipts",receipt.REC_KEY,block),
            "parent_code_proof":read_proof("parent","code",receipt.CODE_KEY,parent),
            "target_code_proof":read_proof("block","code",receipt.CODE_KEY,block),
            "parent_pending_proof":read_proof("parent","pending",receipt.PENDING_KEY,parent),
            "target_pending_proof":read_proof("block","pending",receipt.PENDING_KEY,block)}
        files[f"receipt-{i}.json"]=encode(ev)
    report={"scope":"UNVERIFIED offline assembly; not finality, proof validation, or qualification",
        "source_stage_manifest_sha256":digest(stage_manifest_bytes),
        "source_raw_manifest_sha256":digest(raw_manifest_bytes),
        "source_observation_sha256":[digest(data) for data in observation_bytes],
        "input_sha256":{name:digest(data) for name,data in files.items()}}
    return files,report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture",type=Path,help="later finality capture within pinned run")
    parser.add_argument("output",type=Path,help="new output directory within pinned run")
    args=parser.parse_args()
    core.run.check(not args.output.is_symlink(),"output is a symlink")
    capture=Path(os.path.abspath(args.capture))
    core.run.check(capture.is_relative_to(native.RUN_DIR), "capture outside pinned run")
    output=native.in_run(args.output)
    core.run.check(not output.exists(),"output exists")
    files,report=assemble(capture,native.DEPOSIT_EVIDENCE,native.RUN_DIR/"deposit-stage-proofs",
        native.RUN_DIR/"deposit-raw-proofs")
    collector.write_new(output,files,report)
    print(json.dumps(report,indent=2))

if __name__ == "__main__": main()
