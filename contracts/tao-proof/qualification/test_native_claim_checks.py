# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic consistency tests; no proof authentication, signing or RPC."""
import copy
import hashlib
import unittest
from unittest.mock import patch
import native_claim_checks as c

class ClaimTest(unittest.TestCase):
    def setUp(self):
        self.leaf={"instance":"0x"+c.core.INSTANCE.hex(),"epoch":7,"height":2,"index":0,
            "intent":"0x"+c.INTENT.hex(),"kind":0,"amount":40_000,"beneficiary":"0x"+"01"*32,"siblings":[]}
        root=hashlib.sha256(c.leaf_bytes(self.leaf)).hexdigest()
        boundary={"deposits_count":2,"deposits_digest":"33"*32,"deposits_cumulative":1_000_100_000,
            "supply":1_000_060_000,"issued_withdrawals":40_000,"issued_deposit_refunds":0,
            "fee_account_transferred":0,"escrow_deposited":0,"escrow_refunded":0}
        self.statement={"height":2,"epoch":7,"mode":0,"predecessor":c.b.A_HEAD.hex(),
            "outbox_count":1,"outbox_root":root,"post_version":4,"post_state_root":"44"*32,"new":boundary}
        self.public=b"synthetic"*97
        self.public=self.public[:873]; self.assertEqual(len(self.public),873)
        digest=hashlib.sha256(self.public).hexdigest()
        self.accepted={"accepted_head":"0x"+digest,"accepted_root":"0x"+"44"*32,"accepted_version":4,
            "accepted_boundary":boundary,"proof_snapshot":{"public_sha256":digest}}
        patcher=patch.object(c.core.decode_public,"decode_public",return_value={"statement":self.statement})
        patcher.start(); self.addCleanup(patcher.stop)
        tx="0x"+"55"*32; block="0x"+"66"*32
        topic="0x"+c.core.keccak(text="Redeemed(uint64,uint64,bytes32,uint8,uint64,bytes32)").hex()
        log={"address":c.outcome.VAULT,"topics":[topic,"0x"+(2).to_bytes(32,"big").hex(),
            "0x"+bytes(32).hex(),self.leaf["intent"]],"data":"0x"+c.core.encode(["uint8","uint64","bytes32"],
            (0,40_000,c.BENEFICIARY)).hex(),"removed":False,"transactionHash":tx,"blockHash":block,
            "blockNumber":"0xaaa","transactionIndex":"0x0"}
        self.receipt={"status":"0x1","logs":[log],"transactionHash":tx,"blockHash":block,
            "blockNumber":"0xaaa","transactionIndex":"0x0"}
        self.obs={"leaf":self.leaf,"receipt":self.receipt,"source_before":1_000_100_500,
            "source_after":1_000_060_500,"recipient_before":0,"recipient_after":40_000,
            "principal":1_000_100_000,"paid_before":0,"paid_after":40_000,
            "spent_before":(False,False),"spent_after":(True,True),
            "replay":{"error":{"data":c.INVALID_CLAIM}},"recipient_absent_before":True,
            "recipient_exists_after":True}

    def test_leaf_and_calldata_bind_actual_accepted_head(self):
        result=c.claim_calldata(self.public,self.leaf,self.accepted)
        self.assertTrue(result.startswith("0x4dcb1d0d"))
        with self.assertRaises(ValueError): c.claim_calldata(b"z"*873,self.leaf,self.accepted)
        for field,value in (("beneficiary","0x"+"02"*32),("amount",40_001),("index",1),
                            ("intent","0x"+"cd"*32),("siblings",["0x"+"00"*32])):
            leaf=dict(self.leaf,**{field:value})
            with self.subTest(field=field),self.assertRaises(ValueError): c.claim_calldata(self.public,leaf,self.accepted)

    def test_forged_root_cannot_authorize_another_intent(self):
        forged=dict(self.leaf,intent="0x"+"cd"*32)
        altered_preimage=c.leaf_bytes(self.leaf).replace(c.INTENT,bytes.fromhex("cd"*32),1)
        self.statement["outbox_root"]=hashlib.sha256(altered_preimage).hexdigest()
        with self.assertRaises(ValueError): c.claim_calldata(self.public,forged,self.accepted)

    def test_outbox_root_and_boundary_mutations_fail(self):
        for key,value in (("outbox_count",2),("outbox_root","00"*32),("post_state_root","00"*32),
                          ("post_version",5),("predecessor","00"*32)):
            old=self.statement[key]; self.statement[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError): c.claim_calldata(self.public,self.leaf,self.accepted)
            self.statement[key]=old
        bad=copy.deepcopy(self.accepted); bad["accepted_boundary"]["supply"]-=1
        with self.assertRaises(ValueError): c.claim_calldata(self.public,self.leaf,bad)

    def test_provisional_observation_and_replay(self):
        self.assertIn("provisional",c.check_observation(**self.obs)["scope"])
        for key,value in (("source_after",1_000_060_499),("recipient_after",39_999),
            ("paid_after",0),("spent_before",(False,True)),("spent_after",(True,False)),
            ("replay",{"result":"0x"}),("recipient_absent_before",1),("recipient_exists_after",False)):
            bad=dict(self.obs,**{key:value})
            with self.subTest(key=key),self.assertRaises(ValueError): c.check_observation(**bad)

    def test_existing_recipient_and_fresh_account_are_both_supported(self):
        self.assertIn("provisional",c.check_observation(**self.obs)["scope"])
        existing=dict(self.obs,recipient_before=123_456,recipient_after=163_456,recipient_absent_before=False)
        self.assertIn("provisional",c.check_observation(**existing)["scope"])
        inconsistent=dict(existing,recipient_absent_before=True)
        with self.assertRaises(ValueError): c.check_observation(**inconsistent)

    def test_redeemed_log_must_match_exact_leaf_and_receipt(self):
        for key,value in (("address","0x"+"00"*20),("topics",[]),("data","0x"),
                          ("removed",True),("blockHash","0x"+"11"*32)):
            obs=copy.deepcopy(self.obs); obs["receipt"]["logs"][0][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError): c.check_observation(**obs)

if __name__ == "__main__": unittest.main()
