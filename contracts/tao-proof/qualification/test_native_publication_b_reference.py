# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic B codec tests: no real chain, proof, signer or guest execution."""
import copy
import hashlib
import json
import unittest
from unittest.mock import patch
import native_publication_b_reference as r

class BReferenceTest(unittest.TestCase):
    def setUp(self):
        self.fixture=b"x"*843; self.outputs=b"synthetic native outputs"
        digest=hashlib.sha3_256(self.fixture).digest()
        patches=[patch.object(r.b,"APPROVED_B_SHA256",hashlib.sha256(self.fixture).hexdigest()),
            patch.object(r.b,"APPROVED_B_ORDERED",digest)]
        for p in patches:p.start();self.addCleanup(p.stop)
        self.anchor={"accepted_head":"0x"+r.b.A_HEAD.hex(),"accepted_root":"0x"+r.b.A_ROOT.hex(),
            "accepted_version":2,"accepted_boundary":dict(r.A_BOUNDARY)}
        self.p={"chain_id":42,"inbox":r.evidence_b.outcome.INBOX,
            "ordered_inputs":"0x"+digest.hex(),"input_count":2,"predecessor":"0x"+r.b.A_HEAD.hex(),
            "epoch":7,"mode":0,"visible_count":2,"eligible_count":2,
            "height":3000,"timestamp":1796561000,"cutoff":2998}
        words=r.core.publication_words(self.p)
        _,self.pid,_=r.evidence_b.candidate(3000,self.p["timestamp"],digest,r.b.A_HEAD,[1188,1190],
            [None if x==bytes(32) else x for x in words])
        for name,value in (("OBSERVED_ID",self.pid),("OBSERVED_HEIGHT",3000),("OBSERVED_TIMESTAMP",self.p["timestamp"])):
            mocked=patch.object(r.evidence_b,name,value);mocked.start();self.addCleanup(mocked.stop)
        withdrawal={"index":0,"sender":r.OWNER,"nonce":0,"amount":40000,"beneficiary":r.BENEFICIARY}
        request=r.reference.sha(b"ranvier/tao-withdrawal/request/v1\0"+bytes.fromhex(r.OWNER)+(0).to_bytes(8,"big")
            +(40000).to_bytes(8,"big")+bytes.fromhex(r.BENEFICIARY))
        _,intent=r.reference._leaf(r.reference.INSTANCE,7,2,withdrawal)
        withdrawal.update(request_digest=request.hex(),intent=intent.hex())
        row={key:"11"*32 for key in ("signed_sha3","asset_type_bcs_sha3","metadata","fixture_module_sha3",
            "vault_module_sha3","owner","agent","sponsor","payee")}
        row.update({key:0 for key in ("sequence","nonce","requested","paid","grant_id","grant_total","status","abort_code")})
        row["before"]={"vault":0,"grant_remaining":0,"receipts":0,"nonce0_used":False,"nonce1_used":False,"payee_balance":0}
        row["after"]=dict(row["before"])
        self.obs={"diagnostic_only":True,"pre_root":r.b.A_ROOT.hex(),"pre_version":2,"post_root":"aa"*32,
            "post_version":4,"kept_count":2,"outputs_sha3":hashlib.sha3_256(self.outputs).hexdigest(),
            "intermediate_roots":["bb"*32,"aa"*32],"publication_timestamp_secs":self.p["timestamp"],
            "timestamp_scope":"caller supplied; independently authenticate publication",
            "expiration_timestamp_secs":[1797164880,1797164880],
            "capability_expirations":[1797164880,1797164880],"parent_clock_microseconds":1796560000000000,
            "replay_protectors":[{"sender":r.AGENT,"kind":"sequence_number","value":0,"parent_sequence":None},
                {"sender":r.OWNER,"kind":"sequence_number","value":3,"parent_sequence":3}],
            "fees":[{"gas_used":2,"gas_unit_price":10,"storage_fee":5,"storage_refund":0,"fee_transfer":20},
                {"gas_used":3,"gas_unit_price":10,"storage_fee":6,"storage_refund":0,"fee_transfer":30}],
            "holding_before":1,"holding_after":51,"holding_inflow_rao":50,
            "pre_supply":1000100000,"post_supply":1000060000,"withdrawal":withdrawal,"alpha_effect_rows":[row]}
    def derive(self):return r.candidate(self.anchor,self.p,self.pid,self.fixture,self.obs,self.outputs)
    def test_synthetic_two_sender_candidate(self):
        result=self.derive(); self.assertEqual(len(result["expected_public"]),873)
        self.assertEqual(len(result["context_bcs"]),550)
        self.assertEqual(result["statement"]["outbox_count"],1)
        self.assertEqual(result["statement"]["new"]["issued_withdrawals"],40000)
        self.assertEqual(result["statement"]["new"]["fee_account_transferred"],50)
        self.assertFalse(result["proof_launch_authorized"]);self.assertFalse(result["submission_authorized"])
        with self.assertRaises(RuntimeError):r.authenticated_reference()
    def test_observed_publication_id_known_answer(self):
        ordered=bytes.fromhex("bf80c2dba8414fd66633b9ce08078b508c87fdce76c9c88659b39064a8b864b8")
        p=dict(self.p,ordered_inputs="0x"+ordered.hex(),height=2637,timestamp=1796572908,cutoff=2635)
        words=r.core.publication_words(p)
        with patch.object(r.b,"APPROVED_B_ORDERED",ordered):
            _,pubid,_=r.evidence_b.candidate(2637,1796572908,ordered,r.b.A_HEAD,[1188,1190],
                [None if word==bytes(32) else word for word in words])
        self.assertEqual(pubid,"0x926249eec8a2d086456d69d2cfed9ef974753028a8bb9674c85a5b90f167ccfa")

    def test_both_senders_have_independent_sequences(self):
        self.assertEqual(self.obs["replay_protectors"][0]["value"],0)
        self.assertEqual(self.obs["replay_protectors"][1]["value"],3)
        self.derive()
        self.obs["replay_protectors"][1]["value"]=1
        with self.assertRaises(ValueError):self.derive()
    def test_file_adapter_is_explicitly_provisional_and_directly_checks_a(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve(); fixture=root/"fixture.bcs";fixture.write_bytes(self.fixture)
            native=root/"native.json";native.write_text(json.dumps(self.obs))
            outputs=root/"outputs.bcs";outputs.write_bytes(self.outputs)
            block="0x"+"aa"*32;parent="0x"+"bb"*32;tx="0x"+"cc"*32
            keys=r.core.inbox_publication_keys(r.evidence_b.outcome.INBOX,self.pid)
            observed={"publication_id":self.pid,"result":{"hash":tx},
                "substrate_mapping":{"substrate_hash":block},"substrate_parent":parent,
                "ethereum_block":{"number":hex(3000),"timestamp":hex(self.p["timestamp"])},
                "storage_words":["0x"+word.hex() for word in r.core.publication_words(self.p)],"storage_keys":keys}
            path=root/"obs.json";path.write_text(json.dumps(observed))
            with patch.object(r.b,"B_TRANSACTIONS",fixture),patch.object(r.evidence_b,"OBSERVED_BLOCK",block), \
                 patch.object(r.evidence_b,"OBSERVED_PARENT",parent),patch.object(r.evidence_b,"OBSERVED_TX",tx), \
                 patch.object(r.accepted_a,"verify",return_value=self.anchor) as verify_a:
                result=r.prepare_from_files(root,root,root,root,path,native,outputs)
                verify_a.assert_called_once()
                self.assertEqual(len(result["expected_public"]),873)
                self.assertFalse(result["submission_authorized"])
                self.assertIn("UNVERIFIED",result["scope"])

    def test_mutations_fail(self):
        cases=[("pre_supply",1),("post_supply",1),("holding_after",50),("diagnostic_only",False),
            ("outputs_sha3","00"*32),("intermediate_roots",["00"*32,"01"*32]),
            ("capability_expirations",[1,1797164880]),("expiration_timestamp_secs",[1796561000,1797164880])]
        for key,value in cases:
            original=copy.deepcopy(self.obs);self.obs[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.derive()
            self.obs=original
        old=self.p["timestamp"];self.p["timestamp"]=r.b.EXPIRY
        with self.assertRaises(ValueError):self.derive()
        self.p["timestamp"]=old
        self.obs["withdrawal"]["intent"]="00"*32
        with self.assertRaises(ValueError):self.derive()

if __name__ == "__main__":unittest.main()
