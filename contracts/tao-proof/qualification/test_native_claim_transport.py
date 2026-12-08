# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic-key and fake-node checks only; no real signing or transaction."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import native_claim_transport as c

class FakeNode:
    def __init__(self,evidence): self.evidence=evidence; self.calls=[]; self.fail=False
    def checked(self): return self
    def batch(self,calls):
        self.calls.append(calls)
        if self.fail: raise RuntimeError("uncertain")
        return [{"result":"fake"}]

class ClaimTransportTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name); self.node=FakeNode(self.path)
        self.signer=c.core.run.Account.from_key(bytes.fromhex("11"*32))
        for p in (patch.object(c.core.run,"ALITH",self.signer),patch.object(c.native,"DEPOSIT_EVIDENCE",self.path)):
            p.start(); self.addCleanup(p.stop)
    def intent(self,changes=None,signer=None):
        data=c.calldata(); req=dict(chainId=42,nonce=8,gas=10_000_000,gasPrice=20_000_000_000,
            to=c.outcome.VAULT,data="0x"+data.hex(),value=0)
        req.update(changes or {})
        raw=bytes((signer or self.signer).sign_transaction(req).raw_transaction)
        digest="0x"+c.core.keccak(raw).hex()
        journal={"chain_id":req["chainId"],"sender":self.signer.address,"nonce":req["nonce"],
            "to":req.get("to"),"value":req["value"],
            "input_sha256":hashlib.sha256(bytes.fromhex(req["data"][2:])).hexdigest(),
            "signed_raw":"0x"+raw.hex(),"signed_tx_hash":digest}
        (self.path/"claim-b-intent.json").write_text(json.dumps(journal))
        return journal["signed_raw"],digest
    def test_exact_static_claim_and_one_shot(self):
        raw=c.calldata(); self.assertEqual(len(raw),324)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),"c22913bf8329970c5b3f23fe58cdcae7743800cd4f4f61ea7120d77e6675e8ef")
        leaf={"instance":"0x"+c.core.INSTANCE.hex(),"epoch":7,"height":2,"index":0,
            "intent":"0x"+c.claim.INTENT.hex(),"kind":0,"amount":40_000,
            "beneficiary":"0x"+c.claim.BENEFICIARY.hex(),"siblings":[]}
        self.assertEqual(hashlib.sha256(c.claim.leaf_bytes(leaf)).hexdigest(),
            "9acb3127f5378a93e075efbd200af237851a5bf0a27e14a36d7d87843a10b1d0")
        signed,digest=self.intent(); node=c.ReviewedClaimNode(self.node,digest)
        self.assertEqual(node.rpc("eth_sendRawTransaction",signed),"fake")
        with self.assertRaises(ValueError): node.rpc("eth_sendRawTransaction",signed)
        self.assertEqual(len(self.node.calls),1)
    def test_wrong_nonce_destination_amount_signer_or_payload_rejected(self):
        other=c.core.run.Account.from_key(bytes.fromhex("22"*32))
        bad=bytearray(c.calldata()); bad[-1]^=1
        cases=[({"nonce":7},None),({"value":1},None),({"to":c.native.DEPOSIT_INBOX},None),
            ({"data":"0x"+bad.hex()},None),({},other)]
        for changes,signer in cases:
            raw,digest=self.intent(changes,signer)
            with self.subTest(changes=changes),self.assertRaises(Exception): c.verify_raw(raw,self.path,digest)
    def test_uncertain_and_mixed_sends_never_repeat(self):
        raw,digest=self.intent(); node=c.ReviewedClaimNode(self.node,digest)
        with self.assertRaises(ValueError): node.batch([("eth_sendRawTransaction",[raw]),("eth_chainId",[])])
        with self.assertRaises(ValueError): node.rpc("eth_sendRawTransaction",raw)
        self.node.fail=True; node=c.ReviewedClaimNode(self.node,digest)
        with self.assertRaises(RuntimeError): node.rpc("eth_sendRawTransaction",raw)
        with self.assertRaises(ValueError): node.rpc("eth_sendRawTransaction",raw)

if __name__=="__main__": unittest.main()
