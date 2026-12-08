# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic signer/fake RPC only; no claim, chain, or proof verification."""
import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import native_claim_sender as s
import native_submission_b_evidence as b_evidence

real_preflight=s._preflight

class Chain:
    def __init__(self): self.sent=[]; self.receipts={}; self.fail=False
    def batch(self,calls):
        raw=calls[0][1][0]; digest="0x"+s.core.keccak(bytes.fromhex(raw[2:])).hex(); self.sent.append(digest)
        if self.fail: raise RuntimeError("uncertain")
        self.receipts[digest]={"hash":digest,"transaction":{"hash":digest,"blockHash":"block"},
            "receipt":{"transactionHash":digest,"blockHash":"block","status":"0x1"}}
        return [{"result":digest}]
class Checked:
    def __init__(self,chain,evidence): self.chain=chain; self.evidence=evidence
    def checked(self): return self.chain
    def batch(self,calls): raise AssertionError(calls)

class ClaimSenderTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.run=Path(self.tmp.name).resolve(); self.evidence=self.run/"evidence"; self.evidence.mkdir()
        self.chain=Chain(); self.signer=s.core.run.Account.from_key(bytes.fromhex("11"*32))
        self.keys=s.deposits._keys(); self.values={name:None for name in self.keys}
        signer=bytearray(56); signer[:4]=(8).to_bytes(4,"little"); signer[16:24]=(500_000_000).to_bytes(8,"little")
        vault=bytearray(56); vault[16:24]=(1_000_100_500).to_bytes(8,"little")
        self.values["alith_account"]=bytes(signer); self.values["vault_account"]=bytes(vault)
        self.values["vault_slot_1"]=bytes.fromhex("33"*32)
        self.leaf={"instance":"0x"+s.core.INSTANCE.hex(),"epoch":7,"height":2,"index":0,
            "intent":"0x"+s.claim.INTENT.hex(),"kind":0,"amount":40_000,
            "beneficiary":"0x"+s.claim.BENEFICIARY.hex(),"siblings":[]}
        self.public=b"x"*873; head=hashlib.sha256(self.public).hexdigest(); self.values["vault_slot_1"]=bytes.fromhex(head)
        self.boundary={"deposits_count":2,"deposits_digest":"c2"*32,"deposits_cumulative":1_000_100_000,
            "supply":1_000_060_000,"issued_withdrawals":40_000,"issued_deposit_refunds":0,
            "fee_account_transferred":0,"escrow_deposited":0,"escrow_refunded":0}
        statement={"height":2,"epoch":7,"mode":0,"predecessor":s.claim.b.A_HEAD.hex(),"outbox_count":1,
            "outbox_root":hashlib.sha256(s.claim.leaf_bytes(self.leaf)).hexdigest(),"post_version":4,
            "post_state_root":"44"*32,"new":self.boundary}
        self.verified={"public_bytes_hex":self.public.hex(),"withdrawal":self.leaf,"outbox_count":1,
            "outbox_root":"0x"+statement["outbox_root"],"accepted_head":"0x"+head,"accepted_root":"0x"+"44"*32,
            "accepted_version":4,"accepted_boundary":self.boundary,"proof_snapshot":{"public_sha256":head},
            "input_sha256":{"proof":"abc"},"recipient_account_sha256":None,
            "post_snapshot":{"block_number":3000,"value_sha256":{k:None if v is None else hashlib.sha256(v).hexdigest()
                for k,v in self.values.items()}}}
        patches=[patch.object(s,"RUN",self.run),patch.object(s,"EVIDENCE",self.evidence),
            patch.object(s.native,"RUN_DIR",self.run),patch.object(s.native,"DEPOSIT_EVIDENCE",self.evidence),
            patch.object(s.core.run,"ALITH",self.signer),patch.object(b_evidence,"verify",return_value=self.verified),
            patch.object(s.core.decode_public,"decode_public",return_value={"statement":statement}),
            patch.object(s.native,"load_pinned_runner",return_value=(None,None)),
            patch.object(s.native,"CheckedNode",side_effect=lambda *a:Checked(self.chain,self.evidence)),
            patch.object(s,"_preflight",return_value={"scope":"fake"}),
            patch.object(s.deposit,"_wait_new_receipt",side_effect=lambda node,digest:self.chain.receipts[digest]),
            patch.object(s.deposit,"_receipt_result",side_effect=lambda node,digest:self.chain.receipts[digest])]
        for obj in patches: obj.start(); self.addCleanup(obj.stop)
        self.keys=s.deposits._keys()
    def observed(self,verified,node,payload,result,digest):
        self.assertEqual(json.loads((self.evidence/"claim-b-tx.json").read_bytes()),result)
        return {"scope":"provisional"}
    def args(self): return tuple(self.run/name for name in ("b-accept","b-pub","a-accept","a-pub","deposit"))
    def test_exact_send_and_read_only_recovery(self):
        with patch.object(s,"_observe",side_effect=self.observed):
            self.assertIn("provisional",s.execute(*self.args())["scope"]); s.execute(*self.args())
        self.assertEqual(len(self.chain.sent),1)
    def test_direct_verifier_failure_prevents_sign_or_node(self):
        with patch.object(b_evidence,"verify",side_effect=ValueError("no B finality")), \
             patch.object(s,"_intent") as sign,patch.object(s.native,"load_pinned_runner") as load:
            with self.assertRaisesRegex(ValueError,"no B finality"): s.execute(*self.args())
            sign.assert_not_called(); load.assert_not_called()
        self.assertEqual(self.chain.sent,[])
    def test_unknown_never_resends_and_revert_is_durable(self):
        self.chain.fail=True
        with self.assertRaises(RuntimeError): s.execute(*self.args())
        with self.assertRaises(KeyError): s.execute(*self.args())
        self.assertEqual(len(self.chain.sent),1)
        digest=self.chain.sent[0]
        self.chain.receipts[digest]={"hash":digest,"transaction":{"hash":digest,"blockHash":"block"},
            "receipt":{"transactionHash":digest,"blockHash":"block","status":"0x0"}}
        with patch.object(s,"_observe") as observe:
            with self.assertRaisesRegex(ValueError,"claim reverted"): s.execute(*self.args())
            self.assertEqual(json.loads((self.evidence/"claim-b-tx.json").read_bytes())["receipt"]["status"],"0x0")
            observe.assert_not_called()
        self.assertEqual(len(self.chain.sent),1)
    def test_forged_leaf_or_non_path_bundle_fails(self):
        self.verified["withdrawal"]["beneficiary"]="0x"+"02"*32
        with self.assertRaises(ValueError): s.execute(*self.args())
        with self.assertRaises(ValueError): s.execute({},*self.args()[1:])
        self.assertEqual(self.chain.sent,[])
    def test_claim_lock_and_orphans_fail_before_verifier(self):
        import fcntl
        with (self.run/"alith-signer.lock").open("a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError): s.execute(*self.args())
        (self.evidence/"claim-b-tx.json").touch()
        with self.assertRaises(ValueError): s.execute(*self.args())
        self.assertEqual(self.chain.sent,[])
    def test_provisional_observation_checks_balances_nullifiers_and_replay(self):
        digest="0x"+"aa"*32; height=4000; blockhash="0x"+"11"*32; parenthash="0x"+"22"*32
        block={"hash":blockhash,"parentHash":parenthash,"number":hex(height),"transactions":[digest]}
        parent={"hash":parenthash,"number":hex(height-1)}
        payload="0x"+s.transport.calldata().hex()
        tx={"hash":digest,"blockHash":blockhash,"blockNumber":hex(height),"transactionIndex":"0x0",
            "from":self.signer.address,"to":s.outcome.VAULT,"nonce":"0x8","chainId":"0x2a",
            "value":"0x0","input":payload,"gas":hex(10_000_000),"gasPrice":hex(20_000_000_000)}
        topic="0x"+s.core.keccak(text="Redeemed(uint64,uint64,bytes32,uint8,uint64,bytes32)").hex()
        log={"address":s.outcome.VAULT,"topics":[topic,"0x"+s.core.evm_word(2).hex(),"0x"+bytes(32).hex(),
            self.leaf["intent"]],"data":"0x"+s.core.encode(["uint8","uint64","bytes32"],(0,40_000,s.claim.BENEFICIARY)).hex(),
            "removed":False,"transactionHash":digest,"blockHash":blockhash,"blockNumber":hex(height),"transactionIndex":"0x0"}
        receipt={"transactionHash":digest,"blockHash":blockhash,"blockNumber":hex(height),"transactionIndex":"0x0",
            "from":self.signer.address,"to":s.outcome.VAULT,"status":"0x1","logs":[log]}
        result={"hash":digest,"transaction":tx,"receipt":receipt}
        keys=s.deposits._keys(); extra=s.claim_keys.keys(); before=dict(self.values); after=dict(before)
        payer=bytearray(before["alith_account"]); payer[:4]=(9).to_bytes(4,"little"); after["alith_account"]=bytes(payer)
        vault=bytearray(before["vault_account"]); vault[16:24]=(1_000_060_500).to_bytes(8,"little"); after["vault_account"]=bytes(vault)
        after["vault_slot_22"]=s.core.evm_word(40_000)
        before_raw={keys[k]:v for k,v in before.items()}; after_raw={keys[k]:v for k,v in after.items()}
        for name in ("spent_position","spent_intent"): before_raw[extra[name]]=None; after_raw[extra[name]]=s.core.evm_word(1)
        before_raw[extra["recipient_account"]]=None
        recipient=bytearray(56); recipient[16:24]=(40_000).to_bytes(8,"little"); after_raw[extra["recipient_account"]]=bytes(recipient)
        class Node:
            def __init__(self): self.bad_replay=False; self.final="sub"
            def rpc(self,method,*args):
                if method=="eth_getBlockByHash": return block if args[0]==blockhash else parent
                raise AssertionError(method)
            def batch(self,calls):
                output=[]
                for method,args in calls:
                    row={"jsonrpc":"2.0","id":len(output)}
                    if method=="state_getStorage":
                        value=(before_raw if args[1]=="parent-sub" else after_raw)[args[0]]
                        row["result"]=None if value is None else "0x"+value.hex()
                    elif method=="chain_getBlockHash": row["result"]="parent-sub" if args[0]==height-1 else self.final
                    elif method=="eth_call":
                        if self.bad_replay: row["result"]="0x"
                        else: row["error"]={"data":s.claim.INVALID_CLAIM}
                    else: raise AssertionError(method)
                    output.append(row)
                return output
        node=Node(); mapped={"substrate_parent":"parent-sub","transaction_hashes":[digest]}
        def mapper(node,number,evm): return ("sub",mapped) if number==height else ("parent-sub",{})
        with patch.object(s.deposit,"_mapped_block",side_effect=mapper):
            observed=s._observe(self.verified,node,payload,result,digest)
            self.assertEqual(observed["recipient_after"],40_000)
            node.bad_replay=True
            with self.assertRaises(ValueError): s._observe(self.verified,node,payload,result,digest)
            node.bad_replay=False; after_raw[extra["spent_intent"]]=None
            with self.assertRaises(ValueError): s._observe(self.verified,node,payload,result,digest)
            after_raw[extra["spent_intent"]]=s.core.evm_word(1)
            for name in ("vault_account","recipient_account","vault_slot_22"):
                key=keys[name] if name in keys else extra[name]; original=after_raw[key]
                after_raw[key]=bytes(len(original))
                with self.subTest(name=name),self.assertRaises(ValueError): s._observe(self.verified,node,payload,result,digest)
                after_raw[key]=original
            for name in ("alith_account","vault_account"):
                key=keys[name]; original=after_raw[key]; altered=bytearray(original); altered[4]^=1
                after_raw[key]=bytes(altered)
                with self.subTest(metadata=name),self.assertRaises(ValueError): s._observe(self.verified,node,payload,result,digest)
                after_raw[key]=original
            log["data"]="0x"
            with self.assertRaises(ValueError): s._observe(self.verified,node,payload,result,digest)
            log["data"]="0x"+s.core.encode(["uint8","uint64","bytes32"],(0,40_000,s.claim.BENEFICIARY)).hex()
            block["transactions"].append("0x"+"bb"*32)
            with self.assertRaises(ValueError): s._observe(self.verified,node,payload,result,digest)
            block["transactions"].pop(); node.final="reorg"
            with self.assertRaises(ValueError): s._observe(self.verified,node,payload,result,digest)

    def test_preflight_rejects_bad_nonce_recipient_and_mapping(self):
        keys=s.deposits._keys(); stage=s.claim_keys.keys(); block="0x"+hashlib.blake2b(b"header",digest_size=32).hexdigest()
        evm="0x"+"11"*32
        raw={keys[k]:None if v is None else "0x"+v.hex() for k,v in self.values.items()}
        raw.update({stage["spent_position"]:None,stage["spent_intent"]:None,stage["recipient_account"]:None})
        reserve=(1_000_100_500,500,0,1_000_060_000,40_000,0,1_000_100_500)
        class Node:
            def __init__(self): self.nonce=8; self.final=block; self.raw=raw; self.replay="0x"
            def batch(self,calls):
                output=[]
                for method,args in calls:
                    if method=="chain_getHeader": value={"number":"0x1000","digest":{"logs":[]}}
                    elif method=="eth_getBlockByNumber": value={"number":"0x1000","hash":evm}
                    elif method=="eth_chainId": value="0x2a"
                    elif method=="state_getRuntimeVersion": value={"specVersion":498,"stateVersion":1,"transactionVersion":2}
                    elif method=="state_getStorage": value=self.raw[args[0]]
                    elif method=="eth_call" and args[0].get("data")==s.core.run.data("reserveAccounting()"):
                        value="0x"+s.core.encode(["uint256"]*7,reserve).hex()
                    elif method=="eth_call": value=self.replay
                    elif method=="eth_getTransactionCount": value=hex(self.nonce)
                    elif method=="chain_getBlockHash": value=self.final
                    else: raise AssertionError(method)
                    output.append({"jsonrpc":"2.0","id":len(output),"result":value})
                return output
        node=Node()
        with patch.object(s.mapping,"_pinned_encoder",return_value=lambda h:b"header"), \
             patch.object(s.mapping,"_frontier_hashes",return_value=(bytes.fromhex(evm[2:]),[])), \
             patch.object(s.mapping,"map_header",return_value={"number":4096}):
            self.assertEqual(real_preflight(self.verified,node,"0x"+s.transport.calldata().hex())["source_before"],1_000_100_500)
            for name,bad in (("nonce",9),("final","reorg"),("replay","0x01")):
                original=getattr(node,name); setattr(node,name,bad)
                with self.subTest(name=name),self.assertRaises(ValueError): real_preflight(self.verified,node,"0x"+s.transport.calldata().hex())
                setattr(node,name,original)
            node.raw[stage["recipient_account"]]="0x"+"00"*56
            with self.assertRaises(ValueError): real_preflight(self.verified,node,"0x"+s.transport.calldata().hex())

if __name__=="__main__": unittest.main()
