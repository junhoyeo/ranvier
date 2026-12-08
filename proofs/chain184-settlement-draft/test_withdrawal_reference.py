# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic diagnostic tests; no L1 or execution observations authenticated."""
import copy
import hashlib
import unittest
import withdrawal_reference as r

class ReferenceTest(unittest.TestCase):
    def setUp(self):
        empty={key:(r.ZERO if key=="deposits_digest" else 0) for key in r.BOUNDARY_FIELDS}
        self.input_a=b"synthetic issuance"; self.input_b=b"synthetic signed"
        self.ca={"height":1,"epoch":7,"mode":0,"vkey":r.VKEY,"predecessor":r.ZERO,
            "pre_root":r.GENESIS,"pre_version":0,"old":empty}
        self.pa=self.pub(self.input_a,r.ZERO,100)
        self.oa={"pre_root":r.GENESIS,"pre_version":0,"post_root":"01"*32,"post_version":2,
            "kept_count":2,"outputs_bcs":"0102","alpha_effect_rows":[],"deposit_count":2,
            "deposit_total":1100000,"deposit_digest":"02"*32,"post_supply":1100000}
        self.a=r.issuance_candidate(self.ca,self.pa,self.oa,self.input_a)
        self.cb={"height":2,"epoch":7,"mode":0,"vkey":r.VKEY,
            "predecessor":hashlib.sha256(self.a["public"]).hexdigest(),"pre_root":"01"*32,
            "pre_version":2,"old":copy.deepcopy(self.a["statement"]["new"])}
        self.pb=self.pub(self.input_b,self.cb["predecessor"],120)
        self.ob={"pre_root":"01"*32,"pre_version":2,"post_root":"03"*32,"post_version":4,
            "kept_count":2,"outputs_bcs":"0304","alpha_effect_rows":[],
            "parent_clock_microseconds":100000000,"expiration_timestamp_secs":[121,122],
            "capability_expirations":[120,122],"parent_sequence":4,
            "replay_protectors":[{"kind":"sequence_number","value":4},{"kind":"sequence_number","value":5}],
            "pre_supply":1100000,"post_supply":1060000,"holding_before":5,"holding_after":12,
            "holding_inflow_rao":7,"withdrawal":{"index":0,"amount":40000,"beneficiary":"04"*32,
                "sender":"05"*32,"nonce":8}}
    def pub(self,input_bytes,pred,timestamp):
        return {"chain_id":42,"inbox":r.INBOX,"ordered_inputs":hashlib.sha3_256(input_bytes).hexdigest(),
            "input_count":2,"predecessor":pred,"epoch":7,"mode":0,"visible_count":2,"eligible_count":2,
            "height":500,"timestamp":timestamp,"cutoff":498}
    def b(self): return r.signed_candidate(self.a["public"],self.a["statement"],self.cb,self.pb,self.ob,self.input_b)
    def test_synthetic_snapshot_and_withdrawal(self):
        b=self.b(); self.assertEqual(len(self.a["public"]),873); self.assertEqual(len(b["public"]),873)
        self.assertEqual(b["statement"]["outbox_count"],1)
        self.assertEqual(b["statement"]["outbox_root"],b["outbox_leaf"])
        self.assertEqual(b["statement"]["new"]["supply"],1060000)
        self.assertEqual(b["statement"]["new"]["issued_withdrawals"],40000)
        self.assertEqual(b["statement"]["new"]["fee_account_transferred"],7)
        self.assertIn("UNAUTHENTICATED",b["scope"])
        self.assertEqual(hashlib.sha256(self.a["public"]).hexdigest(),"22c69967417fcd2ba02a19977c656b95b09ec2b85493efe6d7c80a3339842068")
        self.assertEqual(hashlib.sha256(b["public"]).hexdigest(),"366a6b5d36e0c26f797739c1e88973cc2ad9f8f851fc9bec7fb6feffadf3c7fc")
        with self.assertRaises(RuntimeError): r.real_chain_reference()
    def test_withdrawal_known_request_and_independent_leaf_codec(self):
        import importlib.util
        from pathlib import Path
        path=Path(__file__).resolve().parents[2]/"contracts/tao-proof/generate_vectors.py"
        spec=importlib.util.spec_from_file_location("tao_independent_vectors",path)
        vectors=importlib.util.module_from_spec(spec); spec.loader.exec_module(vectors)
        sender=(0x123).to_bytes(32,"big"); beneficiary=(1).to_bytes(32,"big")
        request=hashlib.sha256(b"ranvier/tao-withdrawal/request/v1\0"+sender+(0).to_bytes(8,"big")
            +(40).to_bytes(8,"big")+beneficiary).hexdigest()
        self.assertEqual(request,"f280db2fac3895c795f2bed7de4655bf3c4dc49dfd3d74fe9d46cac904923ff3")
        withdrawal={"sender":sender.hex(),"nonce":0,"amount":40,"beneficiary":beneficiary.hex(),"index":0}
        root,intent=r._leaf(r.INSTANCE,7,2,withdrawal)
        leaf=vectors.leaf_bytes(bytes.fromhex(r.INSTANCE),7,2,0,intent,0,40,beneficiary)
        self.assertEqual(root,hashlib.sha256(leaf).digest())

    def test_mutations_fail_closed(self):
        cases=[("cb","predecessor",r.ZERO),("cb","pre_root","00"*32),("pb","cutoff",499),
            ("pb","visible_count",1),("ob","post_supply",1),("ob","holding_after",13),
            ("ob","expiration_timestamp_secs",[120,122]),("ob","capability_expirations",[119,122]),
            ("ob","parent_clock_microseconds",121000000),("ob","post_version",5)]
        for field,key,value in cases:
            original=copy.deepcopy(getattr(self,field)); getattr(self,field)[key]=value
            with self.subTest(field=field,key=key), self.assertRaises(ValueError): self.b()
            setattr(self,field,original)
        for field,value in (("amount",0),("index",1),("beneficiary",r.ZERO),("beneficiary",r.VAULT_NATIVE)):
            old=self.ob["withdrawal"][field]; self.ob["withdrawal"][field]=value
            with self.subTest(field=field), self.assertRaises(ValueError): self.b()
            self.ob["withdrawal"][field]=old

if __name__=="__main__": unittest.main()
