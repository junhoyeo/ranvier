# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independent TEST-profile byte reference, *diagnostic only*.

This module never authenticates publication, state, observations or A acceptance.
There is deliberately no production/real-output entry point: a future caller
must first implement proof-backed acquisition and independently authenticate A
acceptance. No signing, proof generation, submission, RPC or network access.
"""
import hashlib
import encode
import unified_context

INSTANCE="888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb"
VKEY="0049217850c384bce9fde89786b6f1aec356118f5c641f3a05b7191cb89f4f17"
VAULT_NATIVE="435572c73d3fd6646057b592aec04fdb6f426e163679b9e8e2674e429e12ae86"
INBOX="5eba1c5821de8fc5db70336b286c226120dff497"
FEE="ce8f2b6be45ebbbaebe4a78881c5f0650e4280df806102db640fe2843a797495"
GENESIS=unified_context.GENESIS
ZERO="00"*32
BOUNDARY_FIELDS=("deposits_count","deposits_digest","deposits_cumulative","supply",
    "issued_withdrawals","issued_deposit_refunds","fee_account_transferred","escrow_deposited","escrow_refunded")


def sha(data): return hashlib.sha256(data).digest()
def h32(value): return encode.fixed(value,32)
def number(value,size): return encode.uint(value,size)
def require(test,message):
    if not test: raise ValueError(message)


def _publication(context, publication, input_bytes, height):
    require(publication["chain_id"] == 42 and publication["inbox"].removeprefix("0x").lower() == INBOX,
        "wrong chain or inbox")
    require(context["height"] == height and context["epoch"] == publication["epoch"] == 7
        and context["mode"] == publication["mode"] == 0 and context["vkey"].removeprefix("0x").lower() == VKEY,
        "wrong context")
    require(context["predecessor"] == publication["predecessor"]
        and publication["ordered_inputs"].removeprefix("0x").lower() == hashlib.sha3_256(input_bytes).hexdigest()
        and publication["input_count"] == 2 and publication["visible_count"] == publication["eligible_count"] == 2,
        "publication mismatch")
    require(type(publication["height"]) is int and publication["height"] >= 2
        and publication["cutoff"] == publication["height"] - 2, "wrong publication cutoff")
    for key in ("height","timestamp","cutoff"): number(publication[key],32)
    return hashlib.sha3_256(input_bytes).digest()


def _boundary(value):
    require(set(value) == set(BOUNDARY_FIELDS), "wrong boundary fields")
    encoded=encode.boundary(value)
    require(value["escrow_refunded"] <= value["escrow_deposited"], "invalid escrow boundary")
    return encoded


def _alpha(instance, epoch, height, ordered, outputs, pre, post, rows):
    require(isinstance(rows,list), "bad effect rows")
    encoded=[]
    for row in rows:
        require(isinstance(row,dict), "alpha effect row must be typed")
        val=encode.alpha_row(row); require(len(val)==413,"bad alpha row")
        encoded.append(val)
    return sha(b"ranvier/qualification/fixture-alpha-effects/v1\0"+h32(instance)+number(epoch,8)
        +number(height,8)+ordered+outputs+h32(pre)+h32(post)+number(len(encoded),8)+b"".join(encoded))


def _leaf(instance, epoch, height, withdrawal):
    require(withdrawal["index"] == 0 and withdrawal["amount"] > 0, "bad withdrawal")
    beneficiary=h32(withdrawal["beneficiary"]); sender=h32(withdrawal["sender"])
    require(beneficiary != bytes(32) and beneficiary != bytes.fromhex(VAULT_NATIVE), "bad beneficiary")
    request=sha(b"ranvier/tao-withdrawal/request/v1\0"+sender+number(withdrawal["nonce"],8)
        +number(withdrawal["amount"],8)+beneficiary)
    intent=sha(b"ranvier/tao-intent/withdrawal/v1\0"+h32(instance)+request)
    leaf=sha(b"ranvier/tao-obligation/leaf/v1\0"+h32(instance)+number(epoch,8)+number(height,8)
        +number(0,8)+intent+number(0,1)+number(withdrawal["amount"],8)+beneficiary)
    return leaf, intent


def _statement(context, publication, observations, input_bytes, old, new, outbox_root, outbox_count):
    height=context["height"]
    ordered=_publication(context,publication,input_bytes,height)
    _boundary(old); _boundary(new)
    require(context["old"] == old and context["pre_root"] == observations["pre_root"]
        and context["pre_version"] == observations["pre_version"], "prestate mismatch")
    kept=observations["kept_count"]
    require(type(kept) is int and kept == 2 and observations["post_version"] == context["pre_version"]+kept,
        "wrong execution version")
    outputs=hashlib.sha3_256(bytes.fromhex(observations["outputs_bcs"].removeprefix("0x"))).digest()
    h32(observations["post_root"])
    tao=sha(b"ranvier/tao-proof/tao-effects/v1\0"+h32(INSTANCE)+number(context["epoch"],8)
        +number(height,8)+encode.boundary(old)+encode.boundary(new)+number(outbox_count,8)+outbox_root)
    alpha=_alpha(INSTANCE,context["epoch"],height,ordered,outputs,context["pre_root"],
        observations["post_root"],observations["alpha_effect_rows"])
    statement=dict(instance=INSTANCE,vkey=VKEY,proof_system=sha(encode.SP1_GROTH16_V61_TAG).hex(),
        execution_spec=unified_context.execution_spec(VAULT_NATIVE).hex(),fee_policy=FEE,
        predecessor=context["predecessor"],height=height,epoch=context["epoch"],mode=context["mode"],
        input_count=2,kept_count=kept,ordered_inputs=ordered.hex(),outputs=outputs.hex(),
        tao_effects=tao.hex(),alpha_effects=alpha.hex(),pre_state_root=context["pre_root"],
        pre_version=context["pre_version"],post_state_root=observations["post_root"],
        post_version=observations["post_version"],old=old,new=new,
        outbox_count=outbox_count,outbox_root=outbox_root.hex())
    public=encode.public_values(statement,42,INBOX,publication)
    require(len(encode.PUBLIC)==33 and len(encode.statement(statement))==808 and len(public)==873,"wrong public length")
    return {"scope":"UNAUTHENTICATED diagnostic only; NOT proof or accepted chain state",
        "public":public,"statement":statement,"publication_id":encode.publication_id(42,INBOX,INSTANCE,publication).hex()}


def issuance_candidate(context,publication,observations,input_bytes):
    require(context["height"]==1 and context["predecessor"]==ZERO and context["pre_root"]==GENESIS
        and context["pre_version"]==0, "wrong issuance genesis")
    old={key:(ZERO if key=="deposits_digest" else 0) for key in BOUNDARY_FIELDS}
    require(observations["alpha_effect_rows"] == [] and observations["deposit_count"] == 2
        and observations["deposit_total"] > 0 and observations["post_supply"] == observations["deposit_total"],
        "invalid issuance totals")
    new=dict(old,deposits_count=2,deposits_digest=observations["deposit_digest"],
        deposits_cumulative=observations["deposit_total"],supply=observations["post_supply"])
    require(h32(new["deposits_digest"]) != bytes(32),"empty deposit digest")
    return _statement(context,publication,observations,input_bytes,old,new,bytes(32),0)


def signed_candidate(a_public,a_statement,context,publication,observations,input_bytes):
    """Pure hypothetical B: caller-provided A is *not* evidence of acceptance."""
    require(len(a_public)==873 and context["height"]==2
        and h32(context["predecessor"])==sha(a_public), "wrong hypothetical predecessor")
    require(a_public.startswith(encode.PUBLIC) and encode.statement(a_statement)==a_public[65:]
        and context["old"]==a_statement["new"]
        and context["pre_root"]==a_statement["post_state_root"]
        and context["pre_version"]==a_statement["post_version"], "A/B lineage mismatch")
    encode.check_publication_time(publication["timestamp"],observations["parent_clock_microseconds"],
        observations["expiration_timestamp_secs"],observations["capability_expirations"])
    encode.check_payment_replay(observations["parent_sequence"],observations["replay_protectors"])
    old=context["old"]; amount=observations["withdrawal"]["amount"]
    require(observations["pre_supply"] == old["supply"] and amount <= old["supply"]
        and observations["post_supply"] == old["supply"]-amount
        and observations["holding_after"]-observations["holding_before"]==observations["holding_inflow_rao"]
        and observations["holding_inflow_rao"] >= 0, "withdrawal conservation mismatch")
    new=dict(old,supply=observations["post_supply"],issued_withdrawals=old["issued_withdrawals"]+amount,
        fee_account_transferred=old["fee_account_transferred"]+observations["holding_inflow_rao"])
    leaf,intent=_leaf(INSTANCE,context["epoch"],context["height"],observations["withdrawal"])
    result=_statement(context,publication,observations,input_bytes,old,new,leaf,1)
    result["withdrawal_intent"]=intent.hex(); result["outbox_leaf"]=leaf.hex()
    return result


def real_chain_reference(*args,**kwargs):
    raise RuntimeError("unavailable: publication and A accepted-head proof verification not implemented")
