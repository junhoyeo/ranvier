# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""B publication evidence collection and fail-closed verification scaffold.

A must be verified directly; no saved PASS report is accepted. Collection is
read-only and unverified. Verification intentionally cannot succeed until a
reviewed verifier authenticates capability expiry from the approved Move state
witness at A's accepted root. Contract-stored timestamp, when eventually
verified, is trusted under pinned runtime and contract bytecode semantics,
not independently bound to an Ethereum header. No signing or sending.
"""
import hashlib
import json
import tempfile
from pathlib import Path

import native_deployment_receipt as receipt
import native_deposit_outcome as outcome
import native_frontier_mapping as mapping
import native_publication_b as b
import native_settlement as native
import native_submission_a_evidence as accepted_a
import private_settlement as core
import retrospective_deposit_assemble as safe
import retrospective_deposit_bundle as deposits
import retrospective_deposit_collect as collector
import encode as wire

OBSERVED_ID="0x926249eec8a2d086456d69d2cfed9ef974753028a8bb9674c85a5b90f167ccfa"
OBSERVED_HEIGHT=2637
OBSERVED_TIMESTAMP=1796572908
OBSERVED_BLOCK="0xe3222b9a1cc23a41382d1ef5bac3e1101835297192ea051fff73c2cdad3cdfcd"
OBSERVED_PARENT="0x9845f2146951cb9ff280c4300f826dda6a9652ead46d04326d095761dda27ef0"
OBSERVED_TX="0x7e1bd886a4c877564aa9454f953696c30510efd6f012911532a9a6df7196ff79"


def check_observed(height,timestamp,pubid):
    """Compare unverified observations; this does not prove inclusion or time."""
    core.run.check(type(height) is int and height==OBSERVED_HEIGHT
        and type(timestamp) is int and timestamp==OBSERVED_TIMESTAMP
        and pubid==OBSERVED_ID, "wrong B provisional observation")


def candidate(height,timestamp,ordered,predecessor,heights,slots):
    """Check claimed publication words only; no proof or authenticity implied."""
    check=core.run.check
    check(type(height) is int and height >= 2 and type(timestamp) is int and 0 < timestamp < b.EXPIRY
        and ordered == b.APPROVED_B_ORDERED and predecessor == b.A_HEAD
        and len(heights)==2 and all(type(x) is int and 0<x<=height-2 for x in heights)
        and heights[0] < heights[1], "wrong B context, maturity or expiry")
    p={"chain_id":42,"inbox":outcome.INBOX,"ordered_inputs":"0x"+ordered.hex(),
        "input_count":2,"predecessor":"0x"+predecessor.hex(),"epoch":7,"mode":0,
        "visible_count":2,"eligible_count":2,"height":height,"timestamp":timestamp,"cutoff":height-2}
    words=core.publication_words(p)
    check(len(slots)==7 and all(actual==(None if expected==bytes(32) else expected)
        for actual,expected in zip(slots,words)), "B publication slot mismatch")
    pubid="0x"+wire.publication_id(42,outcome.INBOX,"0x"+core.INSTANCE.hex(),p).hex()
    return p,pubid,core.inbox_publication_keys(outcome.INBOX,pubid)


def check_fixture(data):
    core.run.check(len(data)==843 and hashlib.sha256(data).hexdigest()==b.APPROVED_B_SHA256
        and hashlib.sha3_256(data).digest()==b.APPROVED_B_ORDERED, "unapproved B fixture")


def _verify_publication(b_bundle,a_bundle,publication_bundle,deposit_bundle,chain_dir=native.RUN_DIR):
    """Authenticate B publication only; does not validate capability expiry."""
    b_bundle,a_bundle,chain_dir=map(Path,(b_bundle,a_bundle,chain_dir))
    keys=deposits._keys()
    names=["finality/capture.json","finality/export.bin","intent.json","tx.json","receipt.json","transactions.bcs","publication.json"]
    names += [f"{stage}-proofs/{name}.json" for stage in ("parent","post") for name in keys]
    names += [f"publication-proofs/{i}.json" for i in range(7)]
    snapshots={name:safe.read_no_symlinks(b_bundle/name) for name in names}
    a_alias=safe.read_no_symlinks(a_bundle/"post-proofs/vault_alias.json")
    a_code=safe.read_no_symlinks(a_bundle/"post-proofs/runtime.json")
    pins={"frontier-receipt-f48e25c":receipt.RECEIPT_BIN_SHA256,
        "subtensor-grandpa-finality-qualification":core.GRANDPA_VERIFY_SHA256,
        "alias_absence-6a0dbff":core.ALIAS_VERIFY_SHA256,"read_proof":core.TRIE_VERIFY_SHA256,
        "read_proof_optional":core.OPTIONAL_TRIE_VERIFY_SHA256}
    binaries={name:safe.read_no_symlinks(chain_dir/"verifier-binaries"/name) for name in pins}
    check=core.run.check
    check(all(hashlib.sha256(binaries[name]).hexdigest()==digest for name,digest in pins.items()), "wrong verifier bytes")
    check_fixture(snapshots["transactions.bcs"])
    a_result=accepted_a.verify(a_bundle,publication_bundle,deposit_bundle,chain_dir)
    check(core.byte32(a_result["accepted_head"])==b.A_HEAD and core.byte32(a_result["accepted_root"])==b.A_ROOT
        and type(a_result["accepted_version"]) is int and a_result["accepted_version"]==2
        and hashlib.sha256(a_alias).hexdigest()==a_result["input_sha256"]["post-proofs/vault_alias.json"]
        and hashlib.sha256(a_code).hexdigest()==a_result["input_sha256"]["post-proofs/runtime.json"], "wrong A anchor")
    meta=json.loads(snapshots["finality/capture.json"]); ev=json.loads(snapshots["receipt.json"])
    p=json.loads(snapshots["publication.json"]); journal=json.loads(snapshots["tx.json"])
    target=meta["finalized_head"]
    check(meta["genesis"]==core.L1_GENESIS and type(meta["finalized_number"]) is int
        and meta["finalized_number"]>OBSERVED_HEIGHT and ev["finalized_hash"]==target
        and ev["block_hash"]==OBSERVED_BLOCK and ev["transaction_hash"]==OBSERVED_TX
        and ev["allowed_transaction_hashes"]==[OBSERVED_TX] and ev["extrinsic_index"]==2,
        "wrong B capture or receipt input")
    payload=core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",b.APPROVED_B_ORDERED,2,b.A_HEAD,7,0)
    txhash=native.verify_signed_deposit_intent(snapshots["intent.json"],signer=core.run.ALITH.address,chain_id=42,
        nonce=6,inbox=outcome.INBOX,value=0,calldata=bytes.fromhex(payload[2:]),gas_price=20_000_000_000,gas=10_000_000)
    tx=journal["transaction"]; claimed=journal["receipt"]
    check(txhash==OBSERVED_TX==journal["hash"]==tx["hash"]==claimed["transactionHash"]
        and tx["from"].lower()==claimed["from"].lower()==core.run.ALITH.address.lower()
        and tx["to"].lower()==claimed["to"].lower()==outcome.INBOX.lower()
        and int(tx["chainId"],16)==42 and int(tx["nonce"],16)==6 and int(tx["value"],16)==0
        and tx["input"].lower()==payload.lower() and int(claimed["status"],16)==1
        and tx["blockHash"]==claimed["blockHash"] and int(tx["blockNumber"],16)==int(claimed["blockNumber"],16)==OBSERVED_HEIGHT
        and tx["transactionIndex"]==claimed["transactionIndex"] and claimed["logs"]==[],"wrong B journal")
    with tempfile.TemporaryDirectory(prefix="ranvier-publication-b-") as tmp:
        scratch=Path(tmp); (scratch/"verifier-binaries").mkdir()
        for name,data in binaries.items():(scratch/"verifier-binaries"/name).write_bytes(data)
        a_folder=scratch/"a";a_folder.mkdir()
        (a_folder/"alias.json").write_bytes(a_alias);(a_folder/"runtime.json").write_bytes(a_code)
        capture=(snapshots["finality/capture.json"],snapshots["finality/export.bin"])
        ancestor=core.verify_ancestor(scratch,scratch,a_result["post_snapshot"]["block_hash"],outcome.VAULT,
            a_folder/"alias.json",a_folder/"runtime.json",capture)
        check(ancestor["finalized_hash"]==target
            and ancestor["ancestor"]["state_root"]==a_result["post_snapshot"]["state_root"]
            and ancestor["ancestor"]["block_number"]==a_result["post_snapshot"]["block_number"], "A not on B ancestry")
        result,_=receipt.verify_snapshot(binaries["frontier-receipt-f48e25c"],ev,snapshots["finality/export.bin"])
        check(result["block_hash"]==OBSERVED_BLOCK and result["parent_hash"]==OBSERVED_PARENT
            and result["transaction_hash"]==OBSERVED_TX and result["status"]==1 and result["logs"]==[]
            and result["substrate_index"]==2 and result["ethereum_block_hash"]==claimed["blockHash"]
            and result["ethereum_index"]==int(claimed["transactionIndex"],16), "wrong authenticated B receipt")
        values=[]; ancestors=[]
        for stage,block in (("parent",OBSERVED_PARENT),("post",OBSERVED_BLOCK)):
            folder=scratch/(stage+"-proofs");folder.mkdir()
            for name in keys:(folder/(name+".json")).write_bytes(snapshots[f"{stage}-proofs/{name}.json"])
            verified=core.verify_ancestor(scratch,scratch,block,outcome.VAULT,folder/"vault_alias.json",folder/"runtime.json",capture)
            check(verified["finalized_hash"]==target and verified["ancestor"]["block_hash"]==block,"wrong B ancestor")
            header=verified["ancestor"];ancestors.append(header)
            values.append({name:core.optional_proved(scratch,header["state_root"],block,key,folder/(name+".json"))[0]
                for name,key in keys.items()})
        check(ancestors[0]["block_number"]==OBSERVED_HEIGHT-1 and ancestors[1]["block_number"]==OBSERVED_HEIGHT
            and ancestors[0]["block_number"]>=ancestor["ancestor"]["block_number"]
            and result["parent_state_root"]==ancestors[0]["state_root"] and result["state_root"]==ancestors[1]["state_root"],
            "wrong B root or ancestry")
        expected=a_result["post_snapshot"]["value_sha256"]
        check(all((None if v is None else hashlib.sha256(v).hexdigest())==expected[name]
            for name,v in values[0].items()),"B parent differs from accepted A state")
        check(all(values[0][name]==values[1][name] for name in keys if name!="alith_account"), "B changed pinned state")
        before=core.decode_account_info_v498(values[0]["alith_account"])
        after=core.decode_account_info_v498(values[1]["alith_account"])
        check(before["nonce"]==6 and after["nonce"]==7 and all(before[k]==after[k] for k in
            ("consumers","providers","sufficients","reserved","frozen","flags")), "wrong B account state")
        pubid="0x"+wire.publication_id(42,outcome.INBOX,"0x"+core.INSTANCE.hex(),p).hex()
        pubkeys=core.inbox_publication_keys(outcome.INBOX,pubid);folder=scratch/"publication-proofs";folder.mkdir()
        values_pub=[]
        for i,key in enumerate(pubkeys):
            path=folder/f"{i}.json";path.write_bytes(snapshots[f"publication-proofs/{i}.json"])
            values_pub.append(core.optional_proved(scratch,ancestors[1]["state_root"],OBSERVED_BLOCK,key,path)[0])
        checked,pubid_checked,_=candidate(p["height"],p["timestamp"],b.APPROVED_B_ORDERED,b.A_HEAD,[1188,1190],values_pub)
        check(checked==p and pubid_checked==pubid, "wrong B publication")
        check_observed(p["height"],p["timestamp"],pubid)
    return {"scope":"authenticated B publication under pinned contract/runtime semantics; capability NOT verified; no proof authorization",
        "timestamp_assumption":"justified contract-stored timestamp is authoritative under pinned runtime and contract bytecode, not separately Ethereum-header-bound",
        "publication_id":pubid,"block":OBSERVED_BLOCK,"parent":OBSERVED_PARENT,"height":p["height"],
        "timestamp":p["timestamp"],"cutoff":p["cutoff"],"predecessor":"0x"+b.A_HEAD.hex(),
        "ordered_inputs":"0x"+b.APPROVED_B_ORDERED.hex(),"transaction_hash":OBSERVED_TX,
        "capability_expiry_verified":False,"proof_launch_authorized":False,"submission_authorized":False,
        "input_sha256":{name:hashlib.sha256(data).hexdigest() for name,data in snapshots.items()},
        "verifier_sha256":pins}


def verify(b_bundle,a_bundle,publication_bundle,deposit_bundle,chain_dir=native.RUN_DIR):
    """Authenticate publication and fresh pinned capability replay, or fail closed."""
    from native_publication_b_capability import replay_authenticated
    publication=_verify_publication(b_bundle,a_bundle,publication_bundle,deposit_bundle,chain_dir)
    replay=replay_authenticated(publication)
    return {**publication,"scope":"authenticated B publication and pinned native capability replay; not proof or submission authorization",
        "capability_expiry_verified":True,"capability_replay":replay,
        "proof_launch_authorized":False,"submission_authorized":False}


def collect(node,capture,evidence,deposit_bundle,a_bundle,publication_bundle,chain_dir=native.RUN_DIR):
    """Collect provisional B inputs only after direct A acceptance verification."""
    capture,evidence,deposit_bundle=map(Path,(capture,evidence,deposit_bundle))
    # Snapshot all explicitly named inputs before any RPC; no sender or key call.
    source={"capture.json":safe.read_no_symlinks(capture/"capture.json"),
        "export.bin":safe.read_no_symlinks(capture/"export.bin"),
        "transactions.bcs":safe.read_no_symlinks(b.B_TRANSACTIONS)}
    for kind in ("intent","tx","observation"):
        source[f"publication-b-{kind}.json"]=safe.read_no_symlinks(evidence/f"publication-b-{kind}.json")
    for i in range(2):source[f"deposit-{i}-tx.json"]=safe.read_no_symlinks(deposit_bundle/f"deposit-{i}-tx.json")
    check_fixture(source["transactions.bcs"])
    a_result=accepted_a.verify(a_bundle,publication_bundle,deposit_bundle,chain_dir)
    check=core.run.check
    check(core.byte32(a_result["accepted_head"])==b.A_HEAD and core.byte32(a_result["accepted_root"])==b.A_ROOT
        and type(a_result["accepted_version"]) is int and a_result["accepted_version"]==2,
        "wrong authenticated A predecessor")
    meta=json.loads(source["capture.json"]); target=meta["finalized_head"]
    check(meta["genesis"]==core.L1_GENESIS and type(meta["finalized_number"]) is int
        and isinstance(target,str) and target.startswith("0x") and len(target)==66 and source["export.bin"],"bad finality capture")
    payload=core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",b.APPROVED_B_ORDERED,2,b.A_HEAD,7,0)
    txhash=native.verify_signed_deposit_intent(source["publication-b-intent.json"],signer=core.run.ALITH.address,
        chain_id=42,nonce=6,inbox=outcome.INBOX,value=0,calldata=bytes.fromhex(payload[2:]),
        gas_price=20_000_000_000,gas=10_000_000)
    journal=json.loads(source["publication-b-tx.json"]); obs=json.loads(source["publication-b-observation.json"])
    check(obs["result"]==journal and journal["hash"]==txhash==OBSERVED_TX,"B journal/observation mismatch")
    tx=node.rpc("eth_getTransactionByHash",txhash); claimed=node.rpc("eth_getTransactionReceipt",txhash)
    check(tx==journal["transaction"] and claimed==journal["receipt"] and claimed["transactionHash"]==txhash
        and int(claimed["status"],16)==1 and claimed["logs"]==[],"B receipt observation mismatch")
    height=int(claimed["blockNumber"],16)
    check(height>1 and meta["finalized_number"]>height,"later descendant unavailable")
    evm=node.rpc("eth_getBlockByHash",claimed["blockHash"],False)
    check(evm==obs["ethereum_block"] and int(evm["number"],16)==height,"B block observation mismatch")
    timestamp=int(evm["timestamp"],16); block=node.rpc("chain_getBlockHash",height)
    body=node.rpc("chain_getBlock",block)["block"]; header=body["header"]; parent=header["parentHash"]
    mapped=mapping.map_header(header,block,claimed["blockHash"])
    check(mapped==obs["substrate_mapping"] and mapped["number"]==height
        and mapped["transaction_hashes"]==[txhash] and parent.lower()==obs["substrate_parent"].lower()
        and block.lower()==OBSERVED_BLOCK and parent.lower()==OBSERVED_PARENT
        and len(body["extrinsics"])==3,"B block mapping mismatch")
    scale=mapping._pinned_encoder()(header)
    check("0x"+hashlib.blake2b(scale,digest_size=32).hexdigest()==block.lower(),"header changed")
    heights=[int(json.loads(source[f"deposit-{i}-tx.json"])["receipt"]["blockNumber"],16) for i in range(2)]
    words=[bytes.fromhex(x.removeprefix("0x")) for x in obs["storage_words"]]
    p,pubid,pubkeys=candidate(height,timestamp,b.APPROVED_B_ORDERED,b.A_HEAD,heights,
        [None if x==bytes(32) else x for x in words])
    check(pubid==obs["publication_id"].lower() and obs["storage_keys"]==pubkeys,
        "B publication ID or keys mismatch")
    check_observed(height,timestamp,pubid)
    files={"finality/capture.json":source["capture.json"],"finality/export.bin":source["export.bin"],
        "intent.json":source["publication-b-intent.json"],"tx.json":source["publication-b-tx.json"],
        "source-observation.json":source["publication-b-observation.json"],"transactions.bcs":source["transactions.bcs"],
        "publication.json":collector.encoded(p)}
    ev={"export":"finality/export.bin","finalized_hash":target,"block_hash":block,
        "header_scale":"0x"+scale.hex(),"extrinsic_index":2,"extrinsic_scale":body["extrinsics"][2],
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
    for i,key in enumerate(pubkeys):files[f"publication-proofs/{i}.json"]=collector.encoded(collector.proof(node,key,block))
    return files,{"scope":"UNVERIFIED B RPC capture, not finality, capability validity or authorization",
        "publication_id_claim":pubid,"block_claim":block,"parent_claim":parent,
        "source_sha256":{name:collector.digest(data) for name,data in source.items()},
        "bundle_sha256":{name:collector.digest(data) for name,data in files.items()}}


def collect_to(node,capture,evidence,deposit_bundle,a_bundle,publication_bundle,output,chain_dir=native.RUN_DIR):
    """Persist a new provisional capture; never overwrite existing evidence."""
    files,report=collect(node,capture,evidence,deposit_bundle,a_bundle,publication_bundle,chain_dir)
    collector.write_new(output,files,report)
    return report
