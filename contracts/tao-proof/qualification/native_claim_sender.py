# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unreviewed private claim sender; never invoke without explicit approval.

B acceptance, transaction/receipt inclusion and claim balances require separate
justification and trie proofs. Provisional RPC checks below are not finality.
The caller must exclude other local writers, not merely hold the Alith flock.
"""
import fcntl
import hashlib
import json
from pathlib import Path

import native_claim_checks as claim
import native_claim_proof_keys as claim_keys
import native_claim_transport as transport
import native_deposit_execute as deposit
import native_deposit_outcome as outcome
import native_frontier_mapping as mapping
import native_settlement as native
import retrospective_deposit_bundle as deposits

core=native.core
RUN=native.RUN_DIR
EVIDENCE=native.DEPOSIT_EVIDENCE
PREFIX="claim-b-"


def _payload(verified):
    public=bytes.fromhex(verified["public_bytes_hex"])
    leaf=verified["withdrawal"]
    calldata=claim.claim_calldata(public,leaf,verified)
    core.run.check(calldata=="0x"+transport.calldata().hex()
        and verified["outbox_count"]==1 and core.byte32(verified["outbox_root"])==hashlib.sha256(claim.leaf_bytes(leaf)).digest(),
        "B acceptance leaf or calldata mismatch")
    return calldata


def _batch(node,calls, allow_error=()):
    rows=node.batch(calls)
    core.run.check(isinstance(rows,list) and len(rows)==len(calls) and all(isinstance(row,dict)
        and row.get("jsonrpc")=="2.0" and type(row.get("id")) is int and row["id"]==i
        and (("result" in row and "error" not in row) or (i in allow_error and "error" in row and "result" not in row))
        for i,row in enumerate(rows)),"invalid claim batch")
    return rows


def _decode_account(raw):
    if raw is None: return None
    core.run.check(isinstance(raw,str) and raw.startswith("0x"),"invalid account bytes")
    return core.decode_account_info_v498(bytes.fromhex(raw[2:]))


def _storage(raw):
    core.run.check(raw is None or isinstance(raw,str) and raw.startswith("0x"),"invalid storage bytes")
    return None if raw is None else bytes.fromhex(raw[2:])


def _matches(raw, digest):
    value=_storage(raw)
    return (None if value is None else hashlib.sha256(value).hexdigest())==digest


def _inventory():
    allowed={PREFIX+name+".json" for name in ("preflight","seal","intent","tx","observation")}
    found=set()
    for path in EVIDENCE.iterdir():
        if path.name.startswith(PREFIX):
            core.run.check(path.name in allowed and path.is_file() and not path.is_symlink(),"orphan claim output")
            found.add(path.name)
    core.run.check(not found or {PREFIX+"preflight.json",PREFIX+"seal.json"}<=found,"incomplete claim preflight")
    core.run.check(PREFIX+"tx.json" not in found or PREFIX+"intent.json" in found,"claim result without intent")
    core.run.check(PREFIX+"observation.json" not in found or PREFIX+"tx.json" in found,"claim observation without result")
    return found


def _intent():
    payload=transport.calldata()
    request=dict(chainId=42,nonce=8,gas=10_000_000,gasPrice=20_000_000_000,
        to=outcome.VAULT,data="0x"+payload.hex(),value=0)
    raw=bytes(core.run.ALITH.sign_transaction(request).raw_transaction); digest="0x"+core.keccak(raw).hex()
    core.write_new(EVIDENCE/(PREFIX+"intent.json"),{"chain_id":42,"sender":core.run.ALITH.address,"nonce":8,
        "to":outcome.VAULT,"value":0,"input_sha256":hashlib.sha256(payload).hexdigest(),
        "signed_raw":"0x"+raw.hex(),"signed_tx_hash":digest})
    return "0x"+raw.hex(),digest


def _validate():
    value=json.loads((EVIDENCE/(PREFIX+"intent.json")).read_bytes())
    transport.verify_raw(value["signed_raw"],EVIDENCE,value["signed_tx_hash"])
    return value["signed_raw"],value["signed_tx_hash"]


def _preflight(verified,node,payload):
    first=_batch(node,[("chain_getHeader",[])])[0]["result"]
    substrate="0x"+hashlib.blake2b(mapping._pinned_encoder()(first),digest_size=32).hexdigest()
    number=int(first["number"],16)
    evm_hash="0x"+mapping._frontier_hashes(first["digest"]["logs"])[0].hex()
    mapped=mapping.map_header(first,substrate,evm_hash)
    keys=deposits._keys(); expected=verified["post_snapshot"]["value_sha256"]
    core.run.check(set(keys)==set(expected) and number>=verified["post_snapshot"]["block_number"]
        and mapped["number"]==number,"claim baseline mismatch")
    extras=claim_keys.keys(); selector={"blockHash":evm_hash,"requireCanonical":True}
    calls=[("eth_getBlockByNumber",[hex(number),False]),("eth_chainId",[]),
        ("state_getRuntimeVersion",[substrate])]
    calls += [("state_getStorage",[key,substrate]) for key in keys.values()]
    calls += [("state_getStorage",[extras[name],substrate]) for name in ("spent_position","spent_intent","recipient_account")]
    calls += [("eth_call",[{"to":outcome.VAULT,"data":core.run.data("reserveAccounting()")},selector]),
        ("eth_call",[{"from":core.run.ALITH.address,"to":outcome.VAULT,"gas":hex(10_000_000),
            "gasPrice":hex(20_000_000_000),"value":"0x0","data":payload},selector]),
        ("eth_getTransactionCount",[core.run.ALITH.address,"latest"]),
        ("eth_getTransactionCount",[core.run.ALITH.address,"pending"]),("chain_getBlockHash",[])]
    rows=_batch(node,calls); data=[row["result"] for row in rows]
    evm,chain,version=data[:3]
    core.run.check(evm["hash"].lower()==evm_hash and int(evm["number"],16)==number and chain=="0x2a"
        and version["specVersion"]==498 and version["stateVersion"]==1 and version["transactionVersion"]==2
        and data[-1]==substrate and int(data[-3],16)==int(data[-2],16)==8,"claim head/nonce/runtime changed")
    vals={name:_storage(raw) for name,raw in zip(keys,data[3:3+len(keys)])}
    core.run.check(all((None if value is None else hashlib.sha256(value).hexdigest())==expected[name]
        for name,value in vals.items()),"B accepted state changed")
    i=3+len(keys); position,intent,recipient=data[i:i+3]
    recipient_bytes=_storage(recipient)
    core.run.check(position is None and intent is None
        and (None if recipient_bytes is None else hashlib.sha256(recipient_bytes).hexdigest())
            == verified["recipient_account_sha256"],"claim nullifier or recipient changed")
    source=core.decode_account_info_v498(vals["vault_account"])
    payer=core.decode_account_info_v498(vals["alith_account"])
    before=_decode_account(recipient)
    core.run.check(source["free"]==1_000_100_500 and payer["nonce"]==8
        and payer["free"]>=200_000_500 and vals["vault_slot_22"] in (None,bytes(32))
        and vals["vault_slot_1"]==core.byte32(verified["accepted_head"]),"claim balances/counters changed")
    reserve=core.decode(["uint256"]*7,bytes.fromhex(data[-5].removeprefix("0x")))
    boundary=verified["accepted_boundary"]
    core.run.check(reserve==(source["free"],500,0,boundary["supply"],40_000,0,1_000_100_500)
        and data[-4]=="0x", "claim backing or dry run failed")
    return {"scope":"provisional claim preflight; not finality", "block_hash":substrate,
        "ethereum_hash":evm_hash,"block_number":number,"recipient_before":0 if before is None else before["free"],
        "recipient_absent":before is None,"source_before":source["free"]}


def _observe(verified,node,payload,result,digest):
    tx,receipt=result["transaction"],result["receipt"]
    block=node.rpc("eth_getBlockByHash",receipt["blockHash"],False); height=int(block["number"],16)
    parent=node.rpc("eth_getBlockByHash",block["parentHash"],False)
    sub,mapped=deposit._mapped_block(node,height,block["hash"])
    parent_sub,_=deposit._mapped_block(node,height-1,parent["hash"])
    core.run.check(result["hash"].lower()==tx["hash"].lower()==receipt["transactionHash"].lower()==digest
        and mapped["substrate_parent"]==parent_sub.lower() and parent["hash"].lower()==block["parentHash"].lower()
        and int(parent["number"],16)+1==height and mapped["transaction_hashes"]==[digest]
        and [x.lower() for x in block["transactions"]]==[digest]
        and tx["blockHash"].lower()==receipt["blockHash"].lower()==block["hash"].lower()
        and int(tx["blockNumber"],16)==int(receipt["blockNumber"],16)==height
        and int(tx["transactionIndex"],16)==int(receipt["transactionIndex"],16)==0
        and receipt.get("contractAddress") is None
        and tx["from"].lower()==receipt["from"].lower()==core.run.ALITH.address.lower()
        and tx["to"].lower()==receipt["to"].lower()==outcome.VAULT.lower()
        and int(tx["chainId"],16)==42 and int(tx["nonce"],16)==8 and int(tx["value"],16)==0
        and int(tx["gas"],16)==10_000_000 and int(tx["gasPrice"],16)==20_000_000_000
        and tx["input"].lower()==payload.lower(),"claim receipt/transaction mismatch")
    keys=deposits._keys(); extras=claim_keys.keys(); expected=verified["post_snapshot"]["value_sha256"]
    stage_keys=list(keys.items())+[(x,extras[x]) for x in ("spent_position","spent_intent","recipient_account")]
    calls=[("state_getStorage",[key,at]) for at in (parent_sub,sub) for _,key in stage_keys]
    selector={"blockHash":block["hash"],"requireCanonical":True}
    calls += [("eth_call",[{"from":core.run.ALITH.address,"to":outcome.VAULT,"gas":hex(10_000_000),
        "gasPrice":hex(20_000_000_000),"value":"0x0","data":payload},selector]),
        ("chain_getBlockHash",[height-1]),("chain_getBlockHash",[height])]
    replay_index=len(calls)-3; rows=_batch(node,calls,allow_error=(replay_index,)); n=len(stage_keys)
    before={name:_storage(row["result"]) for (name,_),row in zip(stage_keys,rows[:n])}
    after={name:_storage(row["result"]) for (name,_),row in zip(stage_keys,rows[n:2*n])}
    core.run.check(rows[-2]["result"]==parent_sub and rows[-1]["result"]==sub
        and all((None if before[name] is None else hashlib.sha256(before[name]).hexdigest())==expected[name] for name in keys)
        and all(before[name]==after[name] for name in keys if name not in ("vault_account","alith_account","vault_slot_22")),
        "claim parent or immutable post-state mismatch")
    core.run.check(before["spent_position"] is None and before["spent_intent"] is None
        and after["spent_position"]==core.evm_word(1) and after["spent_intent"]==core.evm_word(1)
        and before["vault_slot_22"] in (None,bytes(32)) and after["vault_slot_22"]==core.evm_word(40_000),
        "claim nullifier or paid counters mismatch")
    recipient_before=before["recipient_account"]
    core.run.check((None if recipient_before is None else hashlib.sha256(recipient_before).hexdigest())
        ==verified["recipient_account_sha256"] and after["recipient_account"] is not None,
        "recipient baseline or post-account mismatch")
    source_account_before=core.decode_account_info_v498(before["vault_account"])
    source_account_after=core.decode_account_info_v498(after["vault_account"])
    source_before=source_account_before["free"]
    source_after=source_account_after["free"]
    payer_before=core.decode_account_info_v498(before["alith_account"])
    payer_after=core.decode_account_info_v498(after["alith_account"])
    r_before=None if recipient_before is None else core.decode_account_info_v498(recipient_before)
    r_after=core.decode_account_info_v498(after["recipient_account"])
    metadata=("consumers","providers","sufficients","reserved","frozen","flags")
    core.run.check(source_before==1_000_100_500 and source_after==1_000_060_500
        and source_account_before["nonce"]==source_account_after["nonce"]
        and all(source_account_before[k]==source_account_after[k] for k in metadata)
        and payer_before["nonce"]==8 and payer_after["nonce"]==9
        and payer_after["free"]<=payer_before["free"]
        and all(payer_before[k]==payer_after[k] for k in metadata),"claim vault or payer mismatch")
    claim.check_observation(verified["withdrawal"],receipt,source_before,source_after,
        0 if r_before is None else r_before["free"],r_after["free"],1_000_100_000,0,40_000,
        (False,False),(True,True),rows[replay_index],r_before is None,True)
    return {"scope":"provisional claim RPC observations; not authenticated payout", "result":result,
        "ethereum_block":block,"ethereum_parent":parent,"substrate_mapping":mapped,"substrate_parent":parent_sub,
        "recipient_before":0 if r_before is None else r_before["free"],"recipient_after":r_after["free"],
        "source_before":source_before,"source_after":source_after,"replay_error":claim.INVALID_CLAIM}


def execute(acceptance_bundle,publication_b_bundle,submission_a_bundle,publication_a_bundle,deposit_bundle):
    """Only directly verified B acceptance can precede a fresh one-shot intent."""
    bundles=(acceptance_bundle,publication_b_bundle,submission_a_bundle,publication_a_bundle,deposit_bundle)
    core.run.check(all(isinstance(path,Path) for path in bundles) and native.RUN_DIR==RUN
        and native.DEPOSIT_EVIDENCE==EVIDENCE,"wrong claim run or bundle")
    bundles=tuple(native.in_run(path) for path in bundles)
    with (RUN/"alith-signer.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        found=_inventory()
        import native_submission_b_evidence as evidence
        verified=evidence.verify(*bundles,chain_dir=RUN)
        payload=_payload(verified)
        identity=hashlib.sha256(json.dumps(verified["input_sha256"],sort_keys=True,separators=(",",":")).encode()).hexdigest()
        preflight=EVIDENCE/(PREFIX+"preflight.json"); seal=EVIDENCE/(PREFIX+"seal.json")
        if found:
            data=preflight.read_bytes()
            core.run.check(json.loads(seal.read_bytes())=={"sha256":hashlib.sha256(data).hexdigest(),
                "run_identity":native.RUN_ID,"evidence_sha256":identity,"calldata_sha256":transport.CALLDATA_SHA256},
                "claim preflight mismatch")
        if PREFIX+"intent.json" in found: _validate()
        module,live=native.load_pinned_runner(); checked=native.CheckedNode(module,live,RUN,EVIDENCE)
        if PREFIX+"intent.json" not in found:
            fresh=_preflight(verified,checked,payload)
            if not found:
                core.write_new(preflight,fresh); data=preflight.read_bytes()
                core.write_new(seal,{"sha256":hashlib.sha256(data).hexdigest(),"run_identity":native.RUN_ID,
                    "evidence_sha256":identity,"calldata_sha256":transport.CALLDATA_SHA256})
            raw,digest=_intent(); _validate()
            node=transport.ReviewedClaimNode(checked,digest); sent=node.rpc("eth_sendRawTransaction",raw)
            core.run.check(isinstance(sent,str) and sent.lower()==digest,"claim broadcast mismatch")
            result=deposit._wait_new_receipt(checked,digest)
        else:
            _,digest=_validate(); result=deposit._receipt_result(checked,digest)
        core.write_same_or_new(EVIDENCE/(PREFIX+"tx.json"),result)
        core.run.check(int(result["receipt"]["status"],16)==1,"claim reverted")
        observed=_observe(verified,checked,payload,result,digest)
        core.write_same_or_new(EVIDENCE/(PREFIX+"observation.json"),observed)
        return observed
