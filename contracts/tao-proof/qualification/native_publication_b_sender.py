# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Private B publication sender, not yet reviewed or authorized.

No CLI. Never invoke until the A-submission verifier and the actual bundle are
independently reviewed and an explicit send is authorized. The local snapshot
and eventual B receipt remain provisional. It is impossible to guarantee the
future inclusion timestamp before sending; an expired inclusion is halted and
must not be used for a proof. The caller must exclude other local writers.
"""
import fcntl
import hashlib
import json
from pathlib import Path

import native_deposit_execute as deposit
import native_frontier_mapping as mapping
import native_publication_b as b
import native_settlement as native
import retrospective_deposit_bundle as deposits

core=native.core
RUN=native.RUN_DIR
EVIDENCE=native.DEPOSIT_EVIDENCE
PUBLICATION_BUNDLE=RUN/"publication-a-bundle-c0213ef-first-descendant"
DEPOSIT_BUNDLE=RUN/"deposit-bundle-c0213ef-first-descendant"
PREFIX="publication-b-"


def _check_evidence(verified):
    boundary={"deposits_count":2,"deposits_digest":"c2e312bac85759202426d13beabfdaac042bec83fc9619b53c59c2a64c65e8ec",
        "deposits_cumulative":1_000_100_000,"supply":1_000_100_000,"issued_withdrawals":0,
        "issued_deposit_refunds":0,"fee_account_transferred":0,"escrow_deposited":0,"escrow_refunded":0}
    core.run.check(core.byte32(verified["accepted_head"])==b.A_HEAD
        and core.byte32(verified["accepted_root"])==b.A_ROOT and type(verified["accepted_version"]) is int
        and verified["accepted_version"]==2 and verified["accepted_boundary"]==boundary
        and set(verified["post_snapshot"]["value_sha256"])==set(deposits._keys()),
        "A acceptance evidence does not match fixed B predecessor")


def _snapshot(verified,node):
    """Compare current checked RPC state to A's directly verified post-state.

    The two batches are not atomic. The final head check catches some drift,
    not all; caller must hold the lock and exclude other writers.
    """
    _check_evidence(verified)
    first=node.batch([("chain_getHeader",[])])
    core.run.check(isinstance(first,list) and len(first)==1 and isinstance(first[0],dict)
        and first[0].get("jsonrpc")=="2.0" and type(first[0].get("id")) is int and first[0]["id"]==0
        and "result" in first[0] and "error" not in first[0],"invalid header batch")
    header=first[0]["result"]
    block="0x"+hashlib.blake2b(mapping._pinned_encoder()(header),digest_size=32).hexdigest()
    number=int(header["number"],16)
    keys=deposits._keys(); post=verified["post_snapshot"]
    calls=[("eth_getBlockByNumber",[hex(number),False]),("chain_getBlockHash",[0]),("eth_chainId",[]),
        ("state_getRuntimeVersion",[block])]
    calls += [("state_getStorage",[key,block]) for key in keys.values()]
    calls += [("eth_getTransactionCount",[core.run.ALITH.address,"latest"]),
        ("eth_getTransactionCount",[core.run.ALITH.address,"pending"]),("chain_getBlockHash",[])]
    rows=node.batch(calls)
    core.run.check(isinstance(rows,list) and len(rows)==len(calls) and all(isinstance(row,dict)
        and row.get("jsonrpc")=="2.0" and type(row.get("id")) is int and row["id"]==i
        and "result" in row and "error" not in row for i,row in enumerate(rows)),"invalid B snapshot batch")
    data=[row["result"] for row in rows]; evm=data[0]
    mapped=mapping.map_header(header,block,evm["hash"])
    timestamp=int(evm["timestamp"],16)
    core.run.check(mapped["number"]==number==int(evm["number"],16) and number>=post["block_number"]
        and 0<timestamp<b.EXPIRY and data[1]==core.L1_GENESIS and data[2]=="0x2a"
        and data[3]["specVersion"]==498 and data[3]["stateVersion"]==1 and data[3]["transactionVersion"]==2
        and data[-1]==block and int(data[-3],16)==int(data[-2],16)==6,
        "B state, block, runtime, nonce or expiration mismatch")
    values={}
    for name,raw in zip(keys,data[4:4+len(keys)]):
        core.run.check(raw is None or isinstance(raw,str) and raw.startswith("0x"),"invalid storage value")
        value=None if raw is None else bytes.fromhex(raw[2:])
        actual=None if value is None else hashlib.sha256(value).hexdigest()
        core.run.check(actual==post["value_sha256"][name],"A post-state changed: "+name)
        values[name]=value
    core.run.check(values["vault_slot_0"]==core.evm_word(1) and values["vault_slot_1"]==b.A_HEAD
        and values["vault_slot_9"]==b.A_ROOT and values["vault_slot_10"]==core.evm_word(2)
        and values["alith_alias"] is None and values["vault_alias"] is None
        and core.decode_account_info_v498(values["alith_account"])["nonce"]==6
        and core.decode_account_info_v498(values["vault_account"])["free"]==1_000_100_500,
        "live accepted head, nonce, mapping or reserve changed")
    return {"scope":"provisional preflight; future inclusion timestamp not guaranteed", "block_hash":block,
        "block_number":number,"timestamp":timestamp,"ethereum_hash":evm["hash"],"nonce":6,
        "a_post_block":post["block_hash"],"ordered_inputs":"0x"+b.verified_ordered().hex()}


def _inventory():
    allowed={PREFIX+name+".json" for name in ("preflight","seal","intent","tx","observation")}
    found=set()
    for path in EVIDENCE.iterdir():
        if path.name.startswith(PREFIX):
            core.run.check(path.name in allowed and path.is_file() and not path.is_symlink(),"orphan B artifact")
            found.add(path.name)
    core.run.check(not found or {PREFIX+"preflight.json",PREFIX+"seal.json"}<=found,"incomplete B preflight")
    core.run.check(PREFIX+"tx.json" not in found or PREFIX+"intent.json" in found,"B receipt without intent")
    core.run.check(PREFIX+"observation.json" not in found or PREFIX+"tx.json" in found,"B observation without receipt")
    return found


def _identity(verified):
    data={key:verified[key] for key in ("accepted_head","accepted_root","accepted_version",
        "accepted_boundary","post_snapshot","input_sha256")}
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def _validate_intent(ordered):
    entry=json.loads((EVIDENCE/(PREFIX+"intent.json")).read_bytes())
    context=b.PublicationContext(ordered,entry["signed_tx_hash"])
    b.verify_raw(entry["signed_raw"],EVIDENCE,context)
    return entry["signed_raw"],entry["signed_tx_hash"]


def _new_intent(ordered):
    payload=core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",ordered,2,b.A_HEAD,7,0)
    request=dict(chainId=42,nonce=6,gas=10_000_000,gasPrice=20_000_000_000,
        to=native.DEPOSIT_INBOX,data=payload,value=0)
    raw=bytes(core.run.ALITH.sign_transaction(request).raw_transaction)
    digest="0x"+core.keccak(raw).hex()
    core.write_new(EVIDENCE/(PREFIX+"intent.json"),{"chain_id":42,"sender":core.run.ALITH.address,
        "nonce":6,"to":native.DEPOSIT_INBOX,"value":0,
        "input_sha256":hashlib.sha256(bytes.fromhex(payload[2:])).hexdigest(),
        "signed_raw":"0x"+raw.hex(),"signed_tx_hash":digest})
    return "0x"+raw.hex(),digest


def execute(acceptance_bundle):
    """Reverify A directly; recover existing B hash without signing or sending."""
    core.run.check(isinstance(acceptance_bundle,Path) and native.RUN_DIR==RUN
        and native.DEPOSIT_EVIDENCE==EVIDENCE,"wrong bundle or native run")
    acceptance_bundle=native.in_run(acceptance_bundle)
    with (RUN/"alith-signer.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        found=_inventory()
        # Import and invoke the actual cryptographic verifier; no caller-supplied
        # success JSON or optional verification path can authorize a new intent.
        import native_submission_a_evidence as evidence
        verified=evidence.verify(acceptance_bundle,PUBLICATION_BUNDLE,DEPOSIT_BUNDLE,RUN)
        _check_evidence(verified)
        ordered=b.verified_ordered(); identity=_identity(verified)
        preflight=EVIDENCE/(PREFIX+"preflight.json"); seal=EVIDENCE/(PREFIX+"seal.json")
        if found:
            saved=preflight.read_bytes()
            core.run.check(json.loads(seal.read_bytes())=={"sha256":hashlib.sha256(saved).hexdigest(),
                "run_identity":native.RUN_ID,"evidence_sha256":identity,"ordered_inputs":"0x"+ordered.hex()},
                "B preflight changed")
        intent=EVIDENCE/(PREFIX+"intent.json")
        if PREFIX+"intent.json" in found: _validate_intent(ordered)
        module,live=native.load_pinned_runner(); checked=native.CheckedNode(module,live,RUN,EVIDENCE)
        if not intent.exists():
            fresh=_snapshot(verified,checked)
            core.run.check(fresh["nonce"]==6 and fresh["ordered_inputs"]=="0x"+ordered.hex(),"B preflight mismatch")
            if not found:
                core.write_new(preflight,fresh); saved=preflight.read_bytes()
                core.write_new(seal,{"sha256":hashlib.sha256(saved).hexdigest(),"run_identity":native.RUN_ID,
                    "evidence_sha256":identity,"ordered_inputs":"0x"+ordered.hex()})
            raw,digest=_new_intent(ordered); _validate_intent(ordered)
            node=b.ReviewedPublicationNode(checked,b.PublicationContext(ordered,digest))
            sent=node.rpc("eth_sendRawTransaction",raw)
            core.run.check(isinstance(sent,str) and sent.lower()==digest,"wrong B send hash")
            result=deposit._wait_new_receipt(checked,digest)
        else:
            _,digest=_validate_intent(ordered); result=deposit._receipt_result(checked,digest)
        core.write_same_or_new(EVIDENCE/(PREFIX+"tx.json"),result)
        core.run.check(int(result["receipt"]["status"],16)==1,"B publication reverted")
        observed=b.observe(checked,result,digest,ordered)
        core.write_same_or_new(EVIDENCE/(PREFIX+"observation.json"),observed)
        return observed
