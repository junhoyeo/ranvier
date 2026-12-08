# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pure B-claim consistency checks; NOT a sender or an authorization gate.

Callers must first cryptographically authenticate B acceptance, the accepted
public bytes and leaf, and later authenticate claim receipt and state proofs.
All supplied values may be forged; these checks alone authorize nothing.
"""
import hashlib

import native_publication_b as b
import native_deposit_outcome as outcome
import private_settlement as core

BENEFICIARY=bytes([1])*32
INTENT=bytes.fromhex("7c226e9fd31b7818f7aec69e97123a3f3b25b1e9029488c9ac8424ed8138290c")
AMOUNT=40_000
ED=500
CLAIM_SELECTOR=bytes.fromhex("4dcb1d0d")
INVALID_CLAIM="0x"+core.keccak(text="InvalidClaim()")[:4].hex()


def leaf_bytes(leaf):
    core.run.check(set(leaf)=={"instance","epoch","height","index","intent","kind","amount","beneficiary","siblings"},
        "wrong claim leaf schema")
    core.run.check(all(type(leaf[k]) is int for k in ("epoch","height","index","kind","amount"))
        and core.byte32(leaf["instance"])==core.INSTANCE
        and (leaf["epoch"],leaf["height"],leaf["index"],leaf["kind"],leaf["amount"])==(7,2,0,0,AMOUNT)
        and core.byte32(leaf["intent"])==INTENT and core.byte32(leaf["beneficiary"])==BENEFICIARY
        and leaf["siblings"]==[],"wrong fixed claim leaf")
    return (b"ranvier/tao-obligation/leaf/v1\0"+core.INSTANCE+(7).to_bytes(8,"big")
        +(2).to_bytes(8,"big")+(0).to_bytes(8,"big")+core.byte32(leaf["intent"])
        +bytes([0])+AMOUNT.to_bytes(8,"big")+BENEFICIARY)


def claim_calldata(public,leaf,accepted):
    """Check consistency against caller-supplied B facts; never authenticate them."""
    core.run.check(isinstance(public,bytes) and len(public)==873,"wrong B public bytes")
    digest=hashlib.sha256(public).digest()
    core.run.check(core.byte32(accepted["accepted_head"])==digest
        and accepted["proof_snapshot"]["public_sha256"]==digest.hex(), "B public/head mismatch")
    statement=core.decode_public.decode_public(public)["statement"]
    core.run.check(statement["height"]==2 and statement["epoch"]==7 and statement["mode"]==0
        and core.byte32(statement["predecessor"])==b.A_HEAD
        and statement["outbox_count"]==1 and statement["post_version"]==accepted["accepted_version"]
        and core.byte32(statement["post_state_root"])==core.byte32(accepted["accepted_root"])
        and core.boundary_tuple(statement["new"])==core.boundary_tuple(accepted["accepted_boundary"]),
        "B accepted statement mismatch")
    core.run.check(hashlib.sha256(leaf_bytes(leaf)).digest()==core.byte32(statement["outbox_root"]),
        "withdrawal leaf not in one-leaf outbox")
    tup=(core.INSTANCE,7,2,0,core.byte32(leaf["intent"]),0,AMOUNT,BENEFICIARY)
    encoded=CLAIM_SELECTOR+core.encode(["(bytes32,uint64,uint64,uint64,bytes32,uint8,uint64,bytes32)","bytes32[]"],(tup,[]))
    return "0x"+encoded.hex()


def check_observation(leaf,receipt,source_before,source_after,recipient_before,recipient_after,
                      principal,paid_before,paid_after,spent_before,spent_after,replay,
                      recipient_absent_before,recipient_exists_after):
    """Check provisional observations only; no RPC, finality or proof authority."""
    leaf_bytes(leaf)
    core.run.check(all(type(n) is int and n>=0 for n in
        (source_before,source_after,recipient_before,recipient_after,principal,paid_before,paid_after)),
        "invalid balance observation")
    core.run.check(type(spent_before) is tuple and len(spent_before)==2
        and all(type(value) is bool for value in spent_before) and spent_before==(False,False)
        and type(spent_after) is tuple and len(spent_after)==2
        and all(type(value) is bool for value in spent_after) and spent_after==(True,True),"wrong nullifier state")
    core.run.check(type(recipient_absent_before) is bool and recipient_exists_after is True
        and (not recipient_absent_before or recipient_before==0 and AMOUNT>=ED),
        "recipient account existence mismatch")
    core.run.check(paid_after==paid_before+AMOUNT and paid_after<=principal
        and source_after+AMOUNT==source_before and recipient_after==recipient_before+AMOUNT
        and source_before>=ED+principal-paid_before and source_after>=ED+principal-paid_after,
        "claim balance or reserve mismatch")
    core.run.check(replay.get("error",{}).get("data")==INVALID_CLAIM and "result" not in replay,
        "claim replay did not revert InvalidClaim")
    topic="0x"+core.keccak(text="Redeemed(uint64,uint64,bytes32,uint8,uint64,bytes32)").hex()
    logs=receipt["logs"]
    core.run.check(int(receipt["status"],16)==1 and len(logs)==1,"wrong claim receipt")
    log=logs[0]
    topics=[topic,"0x"+(2).to_bytes(32,"big").hex(),"0x"+bytes(32).hex(),
        "0x"+core.byte32(leaf["intent"]).hex()]
    expected_data="0x"+core.encode(["uint8","uint64","bytes32"],(0,AMOUNT,BENEFICIARY)).hex()
    core.run.check(log["address"].lower()==outcome.VAULT.lower()
        and [x.lower() for x in log["topics"]]==topics and log["data"].lower()==expected_data
        and log.get("removed") is False and log["transactionHash"]==receipt["transactionHash"]
        and log["blockHash"]==receipt["blockHash"] and log["blockNumber"]==receipt["blockNumber"]
        and log["transactionIndex"]==receipt["transactionIndex"],"wrong Redeemed log")
    return {"scope":"provisional observations only; no finality or proof authorization",
        "source_delta":AMOUNT,"recipient_delta":AMOUNT}
