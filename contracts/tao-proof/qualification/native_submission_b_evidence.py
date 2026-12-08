# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Draft offline B acceptance verifier. Requires real later finality; no signing or sending.

Unreviewed: do not use this as claim authorization until independent review and
positive verification against the eventual real submission and justified capture.
"""
import hashlib
import json
import tempfile
from pathlib import Path

import native_deployment_receipt as receipt
import native_deposit_outcome as outcome
import native_publication_b as b
import native_publication_b_evidence as publication_b
import native_settlement as native
import native_submission_a_evidence as accepted_a
import private_settlement as core
import retrospective_deposit_assemble as safe
import retrospective_deposit_bundle as deposits

HEAD = "3f5521dd7296bb6bad6f4abb89f81a3afadf04cb32029761f7a966d69b117909"
ROOT = "b47f8cabee72a008d41a93ad06e21485865a808e717994e4cbd44f74ab8268db"
OUTBOX = "9acb3127f5378a93e075efbd200af237851a5bf0a27e14a36d7d87843a10b1d0"
SOLIDITY_SHA = "b8d64a9aad01a88ef1ab6e05e559d1b438f46ebfaf623b8b0dec2a348cf243a0"
CALLDATA_SHA = "7f8dff0dacff689f42468dfce8cce7c2f7d2a75d67dd18d801224550286601b1"
INTENT = "7c226e9fd31b7818f7aec69e97123a3f3b25b1e9029488c9ac8424ed8138290c"
RECIPIENT = bytes([1])*32
LEAF = {"instance":"0x"+core.INSTANCE.hex(),"epoch":7,"height":2,"index":0,
    "intent":"0x"+INTENT,"kind":0,"amount":40000,"beneficiary":"0x"+RECIPIENT.hex(),"siblings":[]}


def digest(value): return hashlib.sha256(value).hexdigest()


def boundary_keys():
    def mapping(slot): return int.from_bytes(core.keccak(core.evm_word(2)+core.evm_word(slot)),"big")
    base=mapping(17)
    keys={f"boundary_{i}":core.evm_storage_key(outcome.VAULT,(base+i) % 2**256) for i in range(6)}
    keys["outbox_count"]=core.evm_storage_key(outcome.VAULT,mapping(18))
    keys["outbox_root"]=core.evm_storage_key(outcome.VAULT,mapping(19))
    return keys


def claim_keys():
    inner=core.keccak(core.evm_word(2)+core.evm_word(20))
    position=int.from_bytes(core.keccak(core.evm_word(0)+inner),"big")
    intent=int.from_bytes(core.keccak(bytes.fromhex(INTENT)+core.evm_word(21)),"big")
    return {"position":core.evm_storage_key(outcome.VAULT,position),
        "intent":core.evm_storage_key(outcome.VAULT,intent),
        "recipient_account":core.system_account_key(RECIPIENT)}


def boundary_words(boundary):
    def word(value): return None if value==0 else core.evm_word(value)
    return [word(boundary["deposits_count"]),core.byte32(boundary["deposits_digest"]),
        word(boundary["deposits_cumulative"] | (boundary["supply"]<<128)),
        word(boundary["issued_withdrawals"] | (boundary["issued_deposit_refunds"]<<128)),
        word(boundary["fee_account_transferred"] | (boundary["escrow_deposited"]<<128)),
        word(boundary["escrow_refunded"])]


def expected_event(st):
    topic="0x"+core.keccak(text="HeadAccepted(uint64,bytes32,uint64,uint64,bytes32,bytes32,uint64,uint128)").hex()
    data=core.encode(["bytes32","uint64","uint64","bytes32","bytes32","uint64","uint128"],
        [bytes.fromhex(HEAD),st["epoch"],st["outbox_count"],bytes.fromhex(OUTBOX),
         bytes.fromhex(ROOT),st["post_version"],st["new"]["supply"]])
    return {"address":outcome.VAULT.lower(),"topics":[topic,"0x"+core.evm_word(2).hex()],"data":"0x"+data.hex()}


def _names(keys):
    d=["manifest.json","finality/capture.json","finality/export.bin"]
    d += [f"deposit-{i}-{k}.json" for i in range(2) for k in ("intent","tx")]
    d += [f"receipt-{i}.json" for i in range(2)]
    d += [f"{stage}-proofs/{name}.json" for stage in ("parent","first","second-parent","post") for name in keys]
    p=["finality/capture.json","finality/export.bin","publication.json","intent.json","tx.json","receipt.json","deposit-input.bcs"]
    p += [f"{stage}-proofs/{name}.json" for stage in ("parent","post") for name in keys]
    p += [f"publication-proofs/{i}.json" for i in range(7)]
    a=["capture.json","export.bin","manifest.json","intent.json","tx.json","receipt.json","expected","proof.solidity"]
    a += [f"{stage}-proofs/{name}.json" for stage in ("parent","post") for name in keys]
    a += [f"boundary-proofs/{name}.json" for name in accepted_a.boundary_keys()]
    bp=["finality/capture.json","finality/export.bin","intent.json","tx.json","receipt.json","transactions.bcs","publication.json"]
    bp += [f"{stage}-proofs/{name}.json" for stage in ("parent","post") for name in keys]
    bp += [f"publication-proofs/{i}.json" for i in range(7)]
    own=["capture.json","export.bin","manifest.json","intent.json","tx.json","receipt.json","expected","proof.solidity"]
    own += [f"{stage}-proofs/{name}.json" for stage in ("parent","post") for name in keys]
    own += [f"boundary-proofs/{name}.json" for name in boundary_keys()]
    own += [f"claim-proofs/{name}.json" for name in claim_keys()]
    return own,bp,a,p,d


def verify(acceptance_bundle,publication_b_bundle,submission_a_bundle,publication_a_bundle,deposit_bundle,chain_dir=native.RUN_DIR):
    """Rerun prerequisites and verify a future mined B receipt and state offline."""
    check=core.run.check; keys=deposits._keys()
    dirs=(acceptance_bundle,publication_b_bundle,submission_a_bundle,publication_a_bundle,deposit_bundle)
    data=[{n:safe.read_no_symlinks(Path(d)/n) for n in names} for d,names in zip(dirs,_names(keys))]
    own,bp,aa,pa,dd=data
    pins={"frontier-receipt-f48e25c":receipt.RECEIPT_BIN_SHA256,
        "subtensor-grandpa-finality-qualification":core.GRANDPA_VERIFY_SHA256,
        "alias_absence-6a0dbff":core.ALIAS_VERIFY_SHA256,"read_proof":core.TRIE_VERIFY_SHA256,
        "read_proof_optional":core.OPTIONAL_TRIE_VERIFY_SHA256}
    binaries={n:safe.read_no_symlinks(Path(chain_dir)/"verifier-binaries"/n) for n in pins}
    check(all(digest(binaries[n])==v for n,v in pins.items()),"wrong verifier bytes")
    check(digest(own["manifest.json"])==outcome.MANIFEST_SHA256 and len(own["expected"])==873
        and digest(own["expected"])==HEAD and len(own["proof.solidity"])==356
        and digest(own["proof.solidity"])==SOLIDITY_SHA,"wrong pinned inputs")
    request=hashlib.sha256(b"ranvier/tao-withdrawal/request/v1\0"+core.OWNER
        +(0).to_bytes(8,"big")+(40000).to_bytes(8,"big")+RECIPIENT).digest()
    intent=hashlib.sha256(b"ranvier/tao-intent/withdrawal/v1\0"+core.INSTANCE+request).hexdigest()
    check(intent==INTENT,"wrong original withdrawal request or intent")
    dep=json.loads(own["manifest.json"])
    prepared=core.prepare_submission(dep,own["expected"],own["proof.solidity"],LEAF)
    st=prepared["statement"]; calldata=bytes.fromhex(prepared["submit_calldata"][2:])
    check(len(calldata)==1732 and calldata[:4]==bytes.fromhex("18b4d61d") and digest(calldata)==CALLDATA_SHA
        and st["height"]==2 and st["epoch"]==7 and st["post_version"]==4
        and core.byte32(st["post_state_root"])==bytes.fromhex(ROOT)
        and core.byte32(st["outbox_root"])==bytes.fromhex(OUTBOX) and st["outbox_count"]==1,
        "wrong B statement or calldata")
    txhash=native.verify_signed_deposit_intent(own["intent.json"],signer=core.run.ALITH.address,
        chain_id=42,nonce=7,inbox=outcome.VAULT,value=0,calldata=calldata,
        gas_price=20_000_000_000,gas=10_000_000)
    journal=json.loads(own["tx.json"]); tx=journal["transaction"]; claimed=journal["receipt"]
    height=int(claimed["blockNumber"],16)
    check(journal["hash"]==tx["hash"]==claimed["transactionHash"]==txhash
        and tx["from"].lower()==claimed["from"].lower()==core.run.ALITH.address.lower()
        and tx["to"].lower()==claimed["to"].lower()==outcome.VAULT.lower()
        and int(tx["chainId"],16)==42 and int(tx["nonce"],16)==7 and int(tx["value"],16)==0
        and tx["input"].lower()=="0x"+calldata.hex() and int(claimed["status"],16)==1
        and tx["blockHash"]==claimed["blockHash"] and int(tx["blockNumber"],16)==height
        and tx["transactionIndex"]==claimed["transactionIndex"],"wrong submission journal")
    meta=json.loads(own["capture.json"]); ev=json.loads(own["receipt.json"])
    block=ev["block_hash"]; target=meta["finalized_head"]
    check(meta["genesis"]==core.L1_GENESIS and type(meta["finalized_number"]) is int
        and meta["finalized_number"]>height and target!=block and ev["finalized_hash"]==target
        and ev["transaction_hash"]==txhash and ev["allowed_transaction_hashes"]==[txhash],"wrong finality target")
    with tempfile.TemporaryDirectory(prefix="ranvier-accepted-b-") as tmp:
        scratch=Path(tmp); (scratch/"verifier-binaries").mkdir()
        for n,value in binaries.items(): (scratch/"verifier-binaries"/n).write_bytes(value)
        def materialize(name,files):
            root=scratch/name; root.mkdir()
            for rel,value in files.items():
                path=root/rel; path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(value)
            return root
        ob,pb,ab,pab,db=[materialize(str(i),v) for i,v in enumerate(data)]
        pub=publication_b.verify(pb,ab,pab,db,scratch)
        a=accepted_a.verify(ab,pab,db,scratch)
        check(pub["publication_id"]==prepared["publication_id"]
            and core.byte32(pub["ordered_inputs"])==core.byte32(st["ordered_inputs"])
            and core.byte32(st["predecessor"])==core.byte32(a["accepted_head"])
            and core.byte32(st["pre_state_root"])==core.byte32(a["accepted_root"])
            and st["pre_version"]==a["accepted_version"] and st["old"]==a["accepted_boundary"],"wrong B publication or A boundary")
        capture=(own["capture.json"],own["export.bin"])
        pauth=core.verify_ancestor(scratch,scratch,pub["block"],outcome.VAULT,
            pb/"post-proofs/vault_alias.json",pb/"post-proofs/runtime.json",capture)
        check(pauth["finalized_hash"]==target and pauth["ancestor"]["block_number"]<height,
            "B publication is not an ancestor")
        result,_=receipt.verify_snapshot(binaries["frontier-receipt-f48e25c"],ev,own["export.bin"])
        check(result["block_hash"]==block and result["transaction_hash"]==txhash
            and result["ethereum_block_hash"]==claimed["blockHash"]
            and result["ethereum_index"]==int(claimed["transactionIndex"],16)
            and result["substrate_index"]==ev["extrinsic_index"] and result["status"]==1
            and result["logs"]==[expected_event(st)],"wrong authenticated receipt")
        deposits._check_journal_log(claimed,result["logs"],txhash)
        parent=result["parent_hash"]; ancestors=[]; values=[]
        for stage,at in (("parent",parent),("post",block)):
            folder=ob/(stage+"-proofs")
            anc=core.verify_ancestor(scratch,scratch,at,outcome.VAULT,folder/"vault_alias.json",folder/"runtime.json",capture)
            check(anc["finalized_hash"]==target and anc["ancestor"]["block_hash"]==at,"wrong ancestor")
            ancestors.append(anc["ancestor"])
            values.append({n:core.optional_proved(scratch,anc["ancestor"]["state_root"],at,key,folder/(n+".json"))[0] for n,key in keys.items()})
        check([x["block_number"] for x in ancestors]==[height-1,height]
            and result["parent_state_root"]==ancestors[0]["state_root"]
            and result["state_root"]==ancestors[1]["state_root"],"wrong block roots")
        old=a["post_snapshot"]["value_sha256"]
        check(all((None if v is None else digest(v))==old[n] for n,v in values[0].items() if n!="alith_account"),"B parent differs from A")
        check(all(values[0][n]==values[1][n] for n in keys if n!="alith_account" and not (n.startswith("vault_slot_") and int(n[11:])<=10)),"unexpected state change")
        before=core.decode_account_info_v498(values[0]["alith_account"]); after=core.decode_account_info_v498(values[1]["alith_account"])
        check(before["nonce"]==7 and after["nonce"]==8 and all(before[n]==after[n] for n in ("consumers","providers","sufficients","reserved","frozen","flags")),"wrong signer account")
        words=boundary_words(st["new"])
        expected=[core.evm_word(2),bytes.fromhex(HEAD),core.evm_word(7),*words,bytes.fromhex(ROOT),core.evm_word(4)]
        check(all(values[1][f"vault_slot_{i}"]==v for i,v in enumerate(expected)),"wrong B vault state")
        boundary=[core.optional_proved(scratch,ancestors[1]["state_root"],block,key,ob/"boundary-proofs"/(n+".json"))[0] for n,key in boundary_keys().items()]
        check(boundary==words+[core.evm_word(1),bytes.fromhex(OUTBOX)],"wrong boundary or outbox")
        extra={n:core.optional_proved(scratch,ancestors[1]["state_root"],block,key,ob/"claim-proofs"/(n+".json"))[0] for n,key in claim_keys().items()}
        check(extra["position"] is None and extra["intent"] is None,"already spent")
        recipient = None if extra["recipient_account"] is None else core.decode_account_info_v498(extra["recipient_account"])
        snapshot=deposits._post_snapshot(keys,values[1],ancestors[1],block)
    return {"scope":"B acceptance under pinned runtime; not claim authorization", "timestamp_assumption":pub["timestamp_assumption"],
        "accepted_head":"0x"+HEAD,"accepted_root":"0x"+ROOT,"accepted_version":4,"accepted_boundary":st["new"],
        "outbox_count":1,"outbox_root":"0x"+OUTBOX,"withdrawal":LEAF,"public_bytes_hex":own["expected"].hex(),
        "recipient_account":recipient,
        "recipient_account_sha256":None if extra["recipient_account"] is None else digest(extra["recipient_account"]),
        "post_snapshot":snapshot,"transaction_hash":txhash,"input_sha256":{n:digest(v) for n,v in own.items()},
        "proof_snapshot":{"public_sha256":HEAD,"solidity_sha256":SOLIDITY_SHA,"calldata_sha256":CALLDATA_SHA},"verifier_sha256":pins}
