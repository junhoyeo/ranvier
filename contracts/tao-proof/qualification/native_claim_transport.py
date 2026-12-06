# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Narrow claim raw-byte checker; not a B acceptance or authorization gate.

No sender or CLI. An independently reviewed cryptographic B-acceptance gate,
reviewed live state, and explicit authorization are required for any use.
"""
import hashlib
import json
import threading

import native_claim_checks as claim
import native_deposit_outcome as outcome
import native_settlement as native

core=native.core
CALLDATA_SHA256="c22913bf8329970c5b3f23fe58cdcae7743800cd4f4f61ea7120d77e6675e8ef"


def calldata():
    leaf=(core.INSTANCE,7,2,0,claim.INTENT,0,claim.AMOUNT,claim.BENEFICIARY)
    raw=claim.CLAIM_SELECTOR+core.encode(
        ["(bytes32,uint64,uint64,uint64,bytes32,uint8,uint64,bytes32)","bytes32[]"],(leaf,[]))
    core.run.check(len(raw)==324 and raw[:4]==bytes.fromhex("4dcb1d0d")
        and hashlib.sha256(raw).hexdigest()==CALLDATA_SHA256,"claim calldata pin mismatch")
    return raw


def verify_raw(raw_hex,directory,expected_hash):
    core.run.check(directory.resolve()==native.DEPOSIT_EVIDENCE.resolve(),"wrong evidence directory")
    intent_bytes=(directory/"claim-b-intent.json").read_bytes()
    intent=json.loads(intent_bytes)
    digest=native.verify_signed_deposit_intent(intent_bytes,signer=core.run.ALITH.address,
        chain_id=42,nonce=8,inbox=outcome.VAULT,value=0,calldata=calldata(),
        gas_price=20_000_000_000,gas=10_000_000)
    core.run.check(intent["signed_raw"]==raw_hex and digest==expected_hash,"claim intent mismatch")
    return digest


class ReviewedClaimNode:
    """One-shot transport only; caller must establish all claim authority."""
    def __init__(self,checked_node,expected_hash):
        self.__node=checked_node; self.__hash=expected_hash; self.__lock=threading.Lock()
    def batch(self,calls):
        if not any(method=="eth_sendRawTransaction" for method,_ in calls): return self.__node.batch(calls)
        with self.__lock: digest,self.__hash=self.__hash,None
        core.run.check(digest is not None,"claim authorization already consumed")
        core.run.check(len(calls)==1 and calls[0][0]=="eth_sendRawTransaction" and len(calls[0][1])==1,
            "claim mode requires exactly one send")
        verify_raw(calls[0][1][0],self.__node.evidence,digest)
        node=self.__node.checked(); result=node.batch(calls); self.__node.checked()
        return result
    def rpc(self,method,*args):
        row,=self.batch([(method,list(args))]); core.run.check("result" in row,row); return row["result"]
