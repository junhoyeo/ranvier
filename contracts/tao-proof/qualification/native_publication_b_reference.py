# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Provisional B Python reference from separately exported typed native facts.

No signing, sending, proving or guest execution. A is verified directly; B
publication and native observation are NOT authenticated by this module.
Inputs may be fabricated. Outputs are diagnostic and NEVER authorize a proof
or submission. A real path remains unavailable until publication verification
and exporter provenance have been independently reviewed and integrated.
"""
import hashlib
import json
from pathlib import Path

import native_publication_b as b
import native_publication_b_evidence as evidence_b
import native_submission_a_evidence as accepted_a
import private_settlement as core
import retrospective_deposit_assemble as safe
import unified_context
import withdrawal_reference as reference

AGENT="248a89f0f79a4fd6ed52f3e499ac714ad914f527f1dfa0b8796f7d32074a7b83"
OWNER="76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554"
BENEFICIARY="01"*32
A_BOUNDARY={"deposits_count":2,"deposits_digest":"c2e312bac85759202426d13beabfdaac042bec83fc9619b53c59c2a64c65e8ec",
    "deposits_cumulative":1_000_100_000,"supply":1_000_100_000,"issued_withdrawals":0,
    "issued_deposit_refunds":0,"fee_account_transferred":0,"escrow_deposited":0,"escrow_refunded":0}


def _check_a(value):
    core.run.check(core.byte32(value["accepted_head"])==b.A_HEAD and core.byte32(value["accepted_root"])==b.A_ROOT
        and type(value["accepted_version"]) is int and value["accepted_version"]==2
        and value["accepted_boundary"]==A_BOUNDARY, "wrong directly verified A anchor")


def _check_replay(rows):
    """Payment agent and withdrawal owner each use their own parent sequence."""
    core.run.check(isinstance(rows,list) and len(rows)==2, "wrong replay count")
    seen={}
    for row,sender in zip(rows,(AGENT,OWNER)):
        core.run.check(row["sender"].removeprefix("0x").lower()==sender
            and row["kind"]=="sequence_number", "wrong replay sender or kind")
        parent=row["parent_sequence"]
        core.run.check(parent is None or type(parent) is int and 0<=parent<2**64, "invalid parent sequence")
        expected=(0 if parent is None else parent)+seen.get(sender,0)
        core.run.check(type(row["value"]) is int and expected<2**64 and row["value"]==expected,
            "wrong per-sender sequence")
        seen[sender]=seen.get(sender,0)+1


def _check_fees(obs):
    fees=obs["fees"]; core.run.check(isinstance(fees,list) and len(fees)==2,"wrong fee count")
    total=0
    for fee in fees:
        for name in ("gas_used","gas_unit_price","storage_fee","storage_refund","fee_transfer"):
            core.run.check(type(fee[name]) is int and 0<=fee[name]<2**128,"bad fee field")
        transfer=fee["gas_used"]*fee["gas_unit_price"]
        core.run.check(fee["storage_refund"]==0 and fee["fee_transfer"]==transfer
            and fee["storage_fee"]<=transfer, "invalid fee transfer")
        total+=transfer
    core.run.check(total == obs["holding_inflow_rao"]
        and obs["holding_after"]-obs["holding_before"]==total, "holding transfer mismatch")


def candidate(anchor, publication, claimed_id, fixture, obs, outputs):
    """Derive hypothetical B bytes; *none* of the supplied data is authenticated."""
    _check_a(anchor); evidence_b.check_fixture(fixture)
    timestamp=publication["timestamp"]
    core.run.check(type(timestamp) is int and 0<timestamp<b.EXPIRY
        and type(obs["publication_timestamp_secs"]) is int and obs["publication_timestamp_secs"]==timestamp,
        "wrong B timestamp or native execution timestamp")
    core.run.check(obs.get("diagnostic_only") is True and obs["pre_root"].removeprefix("0x").lower()==b.A_ROOT.hex()
        and type(obs["pre_version"]) is int and obs["pre_version"]==2
        and type(obs["post_version"]) is int and obs["post_version"]==4
        and type(obs["kept_count"]) is int and obs["kept_count"]==2
        and obs["outputs_sha3"]==hashlib.sha3_256(outputs).hexdigest(), "native execution context mismatch")
    roots=obs["intermediate_roots"]
    core.run.check(isinstance(roots,list) and len(roots)==2 and len(core.byte32(roots[0]))==32
        and core.byte32(roots[1])==core.byte32(obs["post_root"]), "intermediate root mismatch")
    expirations=obs["expiration_timestamp_secs"]; capability=obs["capability_expirations"]
    core.run.check(isinstance(expirations,list) and len(expirations)==2
        and all(type(x) is int and timestamp < x < 2**64 for x in expirations)
        and isinstance(capability,list) and len(capability)==2
        and all(type(x) is int and timestamp <= x < 2**64 for x in capability)
        and type(obs["parent_clock_microseconds"]) is int
        and 0<=obs["parent_clock_microseconds"]<=timestamp*1_000_000,
        "expired transaction, capability or invalid parent clock")
    _check_replay(obs["replay_protectors"]); _check_fees(obs)
    withdrawal=obs["withdrawal"]; amount=withdrawal["amount"]
    core.run.check(type(amount) is int and amount==40_000 and withdrawal["index"]==0
        and withdrawal["sender"].removeprefix("0x").lower()==OWNER
        and withdrawal["beneficiary"].removeprefix("0x").lower()==BENEFICIARY
        and obs["pre_supply"]==A_BOUNDARY["supply"] and obs["post_supply"]==obs["pre_supply"]-amount,
        "wrong withdrawal or supply")
    request=reference.sha(b"ranvier/tao-withdrawal/request/v1\0"+reference.h32(withdrawal["sender"])
        +reference.number(withdrawal["nonce"],8)+reference.number(amount,8)+reference.h32(withdrawal["beneficiary"]))
    leaf,intent=reference._leaf(reference.INSTANCE,7,2,withdrawal)
    core.run.check(core.byte32(withdrawal["request_digest"])==request
        and core.byte32(withdrawal["intent"])==intent,"wrong withdrawal request or intent")
    old=A_BOUNDARY.copy(); new=dict(old,supply=obs["post_supply"],issued_withdrawals=amount,
        fee_account_transferred=obs["holding_inflow_rao"])
    words=core.publication_words(publication)
    checked_p,pubid,_=evidence_b.candidate(publication["height"],timestamp,b.APPROVED_B_ORDERED,b.A_HEAD,
        [1188,1190],[None if word==bytes(32) else word for word in words])
    core.run.check(checked_p==publication and pubid==claimed_id,"wrong claimed publication")
    evidence_b.check_observed(publication["height"],timestamp,pubid)
    context={"vkey":reference.VKEY,"predecessor":"0x"+b.A_HEAD.hex(),"height":2,"epoch":7,"mode":0,
        "pre_root":b.A_ROOT.hex(),"pre_version":2,"old":old}
    derived=dict(obs,pre_root=b.A_ROOT.hex(),outputs_bcs=outputs.hex(),alpha_effect_rows=obs["alpha_effect_rows"])
    core.run.check(len(derived["alpha_effect_rows"])==1,"wrong payment effect count")
    result=reference._statement(context,publication,derived,fixture,old,new,leaf,1)
    core.run.check("0x"+result["publication_id"]==pubid and len(result["public"])==873,"wrong B public")
    context_bytes=unified_context.unified_context_bcs(context,publication,reference.VAULT_NATIVE)
    return {"scope":"PROVISIONAL UNVERIFIED B publication and native observations; NOT proof/submission authorization",
        "publication_id_claim":pubid,"context_bcs":context_bytes,"expected_public":result["public"],
        "statement":result["statement"],"outbox_leaf":leaf.hex(),"withdrawal_intent":intent.hex(),
        "proof_launch_authorized":False,"submission_authorized":False}


def prepare(acceptance_bundle,publication_a_bundle,deposit_bundle,chain_dir,publication_bytes,fixture_bytes,obs_bytes,outputs):
    """Directly verify A. Other inputs remain untrusted diagnostic bytes."""
    value=accepted_a.verify(acceptance_bundle,publication_a_bundle,deposit_bundle,chain_dir)
    p=json.loads(publication_bytes); obs=json.loads(obs_bytes)
    return candidate(value,p["publication"],p["publication_id"],fixture_bytes,obs,outputs)


def prepare_from_files(acceptance_bundle,publication_a_bundle,deposit_bundle,chain_dir,
                       observation_path,native_observation_path,native_outputs_path):
    """Build exact observed-B candidate after direct A verification; still provisional."""
    observed_bytes=safe.read_no_symlinks(Path(observation_path))
    native_bytes=safe.read_no_symlinks(Path(native_observation_path))
    outputs=safe.read_no_symlinks(Path(native_outputs_path))
    fixture=safe.read_no_symlinks(b.B_TRANSACTIONS)
    observed=json.loads(observed_bytes); obs=json.loads(native_bytes)
    core.run.check(observed["publication_id"]==evidence_b.OBSERVED_ID
        and observed["result"]["hash"]==evidence_b.OBSERVED_TX
        and observed["substrate_mapping"]["substrate_hash"]==evidence_b.OBSERVED_BLOCK
        and observed["substrate_parent"]==evidence_b.OBSERVED_PARENT
        and int(observed["ethereum_block"]["number"],16)==evidence_b.OBSERVED_HEIGHT
        and int(observed["ethereum_block"]["timestamp"],16)==evidence_b.OBSERVED_TIMESTAMP,
        "wrong provisional B observation")
    words=[bytes.fromhex(x.removeprefix("0x")) for x in observed["storage_words"]]
    publication,pubid,keys=evidence_b.candidate(evidence_b.OBSERVED_HEIGHT,evidence_b.OBSERVED_TIMESTAMP,
        b.APPROVED_B_ORDERED,b.A_HEAD,[1188,1190],[None if word==bytes(32) else word for word in words])
    core.run.check(pubid==observed["publication_id"] and keys==observed["storage_keys"],
        "wrong provisional B storage observation")
    value=accepted_a.verify(acceptance_bundle,publication_a_bundle,deposit_bundle,chain_dir)
    result=candidate(value,publication,pubid,fixture,obs,outputs)
    result["source_sha256"]={"b_observation":hashlib.sha256(observed_bytes).hexdigest(),
        "native_observation":hashlib.sha256(native_bytes).hexdigest(),
        "native_outputs":hashlib.sha256(outputs).hexdigest(),"transactions":hashlib.sha256(fixture).hexdigest()}
    return result


def authenticated_reference(*args,**kwargs):
    raise RuntimeError("unavailable: authenticated B publication and independently reviewed native exporter required")
