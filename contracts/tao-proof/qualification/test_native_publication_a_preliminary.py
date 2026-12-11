# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic preliminary checks only; no authentic publication is verified."""
import copy
import hashlib
import json
import unittest
from unittest.mock import patch
import native_publication_a_preliminary as a

class PreliminaryTest(unittest.TestCase):
    def setUp(self):
        self.ordered=hashlib.sha3_256(b"fixture").digest()
        self.p={"chain_id":42,"inbox":a.outcome.INBOX,"ordered_inputs":"0x"+self.ordered.hex(),
            "input_count":2,"predecessor":"0x"+"00"*32,"epoch":7,"mode":0,
            "visible_count":2,"eligible_count":2,"height":1200,"timestamp":1800000000,"cutoff":1198}
        self.slots=[None if x==bytes(32) else x for x in a.core.publication_words(self.p)]
    def candidate(self): return a.candidate(self.p,self.ordered,[1188,1190],bytes(32),self.slots)
    def test_seven_slots_and_candidate_identity(self):
        result=self.candidate()
        self.assertEqual(len(result["storage_keys"]),7)
        self.assertIn("UNVERIFIED",result["scope"])
        with self.assertRaisesRegex(RuntimeError,"native_publication_a_verify"): a.verify_publication()
    def test_mutated_context_slots_or_heights_rejected(self):
        for key,value in (("chain_id",42.0),("chain_id",True),("predecessor","0x"+"11"*32),("eligible_count",1),("cutoff",1197),
                ("mode",1),("input_count",1),("timestamp",-1)):
            old=copy.deepcopy(self.p); self.p[key]=value
            with self.subTest(key=key), self.assertRaises(ValueError): self.candidate()
            self.p=old
        for i in range(7):
            old=self.slots[i]; self.slots[i]=b"x"*32
            with self.subTest(slot=i), self.assertRaises(ValueError): self.candidate()
            self.slots[i]=old
        with self.assertRaises(ValueError): a.candidate(self.p,self.ordered,[1188,1199],bytes(32),self.slots)
        with self.assertRaises(ValueError): a.candidate(self.p,self.ordered,[1188,1190],b"x"*32,self.slots)
    def test_synthetic_signed_journal_only(self):
        signer=a.core.run.Account.from_key(bytes.fromhex("12"*32))
        payload=a.core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",self.ordered,2,bytes(32),7,0)
        raw=bytes(signer.sign_transaction(dict(chainId=42,nonce=4,gas=10000000,gasPrice=20000000000,
            to=a.outcome.INBOX,value=0,data=payload)).raw_transaction)
        digest="0x"+a.core.keccak(raw).hex()
        intent={"chain_id":42,"sender":signer.address,"nonce":4,"to":a.outcome.INBOX,"value":0,
            "signed_raw":"0x"+raw.hex(),"signed_tx_hash":digest,
            "input_sha256":hashlib.sha256(bytes.fromhex(payload[2:])).hexdigest()}
        with patch.object(a.core.run,"ALITH",signer), patch.object(type(signer),"sign_transaction",side_effect=AssertionError("signing forbidden")):
            self.assertEqual(a.check_journal(json.dumps(intent).encode(),self.ordered),digest)
            with self.assertRaises(ValueError): a.check_journal(json.dumps(intent).encode(),bytes(32))

if __name__ == "__main__": unittest.main()
