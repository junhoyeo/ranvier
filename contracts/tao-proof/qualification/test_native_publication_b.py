# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic B inputs/signers; no real transactions or nodes."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import native_publication_b as b

class FakeNode:
    def __init__(self,path): self.evidence=path; self.calls=[]; self.fail=False
    def checked(self): return self
    def batch(self,calls):
        self.calls.append(calls)
        if self.fail: raise RuntimeError("uncertain")
        return [{"result":"fake"}]

class BTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve(); self.ev=self.root/"evidence"; self.ev.mkdir()
        self.witness=self.root/"private-witness"; self.witness.mkdir(mode=0o700)
        self.path=self.witness/"transactions.bcs"; self.bytes=b"x"*843; self.path.write_bytes(self.bytes)
        self.sha=hashlib.sha256(self.bytes).hexdigest(); self.ordered=hashlib.sha3_256(self.bytes).digest()
        self.signer=b.core.run.Account.from_key(bytes.fromhex("11"*32)); self.node=FakeNode(self.ev)
        for patcher in (patch.object(b.native,"RUN_DIR",self.root),patch.object(b.native,"DEPOSIT_EVIDENCE",self.ev),
                patch.object(b.core.run,"ALITH",self.signer)):
            patcher.start(); self.addCleanup(patcher.stop)
    def pins(self):
        return (patch.object(b,"APPROVED_B_SHA256",self.sha),patch.object(b,"APPROVED_B_ORDERED",self.ordered),
            patch.object(b,"B_TRANSACTIONS",self.path))
    def intent(self,changes=None):
        payload=b.core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",self.ordered,2,b.A_HEAD,7,0)
        req=dict(chainId=42,nonce=6,gas=10_000_000,gasPrice=20_000_000_000,to=b.native.DEPOSIT_INBOX,data=payload,value=0)
        req.update(changes or {})
        raw=bytes(self.signer.sign_transaction(req).raw_transaction); digest="0x"+b.core.keccak(raw).hex()
        journal={"chain_id":req["chainId"],"sender":self.signer.address,"nonce":req["nonce"],"to":req["to"],
            "value":req["value"],"input_sha256":hashlib.sha256(bytes.fromhex(req["data"][2:])).hexdigest(),
            "signed_raw":"0x"+raw.hex(),"signed_tx_hash":digest}
        (self.ev/"publication-b-intent.json").write_text(json.dumps(journal))
        return journal["signed_raw"],b.PublicationContext(self.ordered,digest)
    def test_missing_pin_or_path_is_disabled(self):
        with patch.object(b,"APPROVED_B_SHA256",None):
            with self.assertRaises(ValueError): b.verified_ordered()
        with patch.object(b,"B_TRANSACTIONS",None):
            with self.assertRaises(ValueError): b.verified_ordered()
    def test_exact_one_shot_and_uncertain_failure(self):
        with self.pins()[0],self.pins()[1],self.pins()[2]:
            raw,ctx=self.intent(); node=b.ReviewedPublicationNode(self.node,ctx)
            self.assertEqual(node.rpc("eth_sendRawTransaction",raw),"fake")
            with self.assertRaises(ValueError): node.rpc("eth_sendRawTransaction",raw)
            self.node.fail=True; node=b.ReviewedPublicationNode(self.node,ctx)
            with self.assertRaises(RuntimeError): node.rpc("eth_sendRawTransaction",raw)
            with self.assertRaises(ValueError): node.rpc("eth_sendRawTransaction",raw)
    def test_wrong_nonce_predecessor_or_digest_rejected(self):
        with self.pins()[0],self.pins()[1],self.pins()[2]:
            bad=b.core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",self.ordered,2,bytes(32),7,0)
            for change in ({"nonce":5},{"data":bad},{"value":1}):
                raw,ctx=self.intent(change)
                with self.subTest(change=change),self.assertRaises(ValueError): b.verify_raw(raw,self.ev,ctx)
            raw,ctx=self.intent()
            self.path.write_bytes(b"y"*843)
            with self.assertRaises(ValueError): b.verify_raw(raw,self.ev,ctx)
    def test_mixed_batch_and_unapproved_path_rejected(self):
        with self.pins()[0],self.pins()[1],self.pins()[2]:
            raw,ctx=self.intent(); node=b.ReviewedPublicationNode(self.node,ctx)
            with self.assertRaises(ValueError): node.batch([("eth_sendRawTransaction",[raw]),("eth_chainId",[])])
            with self.assertRaises(ValueError): node.rpc("eth_sendRawTransaction",raw)
            self.witness.chmod(0o755)
            with self.assertRaises(ValueError): b.verified_ordered()
    def test_observer_uses_actual_timestamp_and_all_seven_words(self):
        with self.pins()[0],self.pins()[1],self.pins()[2]:
            digest="0x"+"66"*32; height=1200; timestamp=b.EXPIRY-1
            block={"hash":"0x"+"11"*32,"parentHash":"0x"+"22"*32,"number":hex(height),
                "timestamp":hex(timestamp),"transactions":[digest]}
            parent={"hash":block["parentHash"],"number":hex(height-1)}
            payload=b.core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",self.ordered,2,b.A_HEAD,7,0)
            tx={"hash":digest,"blockHash":block["hash"],"blockNumber":hex(height),"transactionIndex":"0x0",
                "from":self.signer.address,"to":b.native.DEPOSIT_INBOX,"nonce":"0x6","chainId":"0x2a",
                "value":"0x0","input":payload,"gas":hex(10_000_000),"gasPrice":hex(20_000_000_000)}
            receipt={"transactionHash":digest,"blockHash":block["hash"],"blockNumber":hex(height),
                "transactionIndex":"0x0","from":self.signer.address,"to":b.native.DEPOSIT_INBOX,"status":"0x1","logs":[]}
            result={"hash":digest,"transaction":tx,"receipt":receipt}
            packed=7|(2<<64)|(2<<136)
            words=[self.ordered,b.A_HEAD,b.core.evm_word(packed),b.core.evm_word(2),
                b.core.evm_word(height),b.core.evm_word(timestamp),b.core.evm_word(height-2)]
            types=["bytes32","bytes32","uint64","uint64","uint8","uint64","uint64","uint256","uint256","uint256"]
            values=(self.ordered,b.A_HEAD,7,2,0,2,2,height,timestamp,height-2)
            class Node:
                def __init__(self): self.words=list(words); self.final="substrate"
                def rpc(self,method,*args):
                    if method=="eth_getBlockByHash": return block if args[0]==block["hash"] else parent
                    raise AssertionError(method)
                def batch(self,calls):
                    data=["0x"+x.hex() for x in self.words]
                    data += ["0x"+b.core.encode(types,values).hex(),self.final]
                    return [{"jsonrpc":"2.0","id":i,"result":x} for i,x in enumerate(data)]
            node=Node(); mapped={"substrate_parent":"parent-substrate","transaction_hashes":[digest]}
            def mapper(node,number,evm): return ("substrate",mapped) if number==height else ("parent-substrate",{})
            with patch.object(b.deposit,"_mapped_block",side_effect=mapper):
                result_b=b.observe(node,result,digest,self.ordered)
                self.assertEqual(result_b["publication_id"],"0x"+b.publication_id(self.ordered,height,timestamp).hex())
                for i in range(7):
                    node.words[i]=bytes([i+1])*32
                    with self.subTest(slot=i),self.assertRaises(ValueError): b.observe(node,result,digest,self.ordered)
                    node.words[i]=words[i]
                node.final="reorg"
                with self.assertRaises(ValueError): b.observe(node,result,digest,self.ordered)
                node.final="substrate"; block["timestamp"]=hex(b.EXPIRY)
                with self.assertRaises(ValueError): b.observe(node,result,digest,self.ordered)
                block["timestamp"]=hex(timestamp); receipt["logs"]=[{}]
                with self.assertRaises(ValueError): b.observe(node,result,digest,self.ordered)
                receipt["logs"]=[]; block["transactions"].append("0x"+"88"*32)
                with self.assertRaises(ValueError): b.observe(node,result,digest,self.ordered)

    def test_expiry_boundary_is_strict(self):
        self.assertEqual(len(b.publication_id(self.ordered,1200,b.EXPIRY-1)),32)
        for timestamp in (0,b.EXPIRY,b.EXPIRY+1):
            with self.assertRaises(ValueError): b.publication_id(self.ordered,1200,timestamp)

if __name__=="__main__": unittest.main()
