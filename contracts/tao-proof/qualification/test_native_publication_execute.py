# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic-key, fake-node tests; no live signing or sending."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import native_publication_execute as e

class FakeChain:
    def __init__(self): self.sends=[]; self.rows={}; self.fail=False
    def batch(self,calls):
        raw=calls[0][1][0]; digest="0x"+e.core.keccak(bytes.fromhex(raw[2:])).hex()
        self.sends.append(digest)
        if self.fail: raise RuntimeError("uncertain")
        self.rows[digest]={"hash":digest,"transaction":{"hash":digest,"blockHash":"block"},
            "receipt":{"transactionHash":digest,"blockHash":"block","status":"0x1"}}
        return [{"result":digest}]

class FakeChecked:
    def __init__(self,chain,evidence): self.chain=chain; self.evidence=evidence
    def checked(self): return self.chain
    def batch(self,calls): raise AssertionError(calls)

class PublicationExecuteTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.run=Path(self.tmp.name); self.evidence=self.run/"evidence"; self.evidence.mkdir()
        self.chain=FakeChain(); self.signer=e.core.run.Account.from_key(bytes.fromhex("11"*32))
        self.issuance,_,_ = e.core.deposit_input([(e.core.OWNER,e.witness.outcome.ALITH_ACCOUNT,100_000),
            (e.core.SPONSOR,e.witness.outcome.ALITH_ACCOUNT,1_000_000_000)])
        self.ordered=e.hashlib.sha3_256(self.issuance).digest()
        self.assertEqual(self.ordered,e.transport.EXPECTED_ORDERED_INPUTS)
        verified={"input_sha256":{"deposit":"abc"}}
        patches=[patch.object(e,"RUN",self.run),patch.object(e,"EVIDENCE",self.evidence),
            patch.object(e.native,"RUN_DIR",self.run),patch.object(e.native,"DEPOSIT_EVIDENCE",self.evidence),
            patch.object(e.core.run,"ALITH",self.signer),patch.object(e.retrospective,"verify",return_value=verified),
            patch.object(e.witness,"export_verified",return_value=self.issuance),
            patch.object(e.native,"load_pinned_runner",return_value=(None,None)),
            patch.object(e.native,"CheckedNode",side_effect=lambda *args:FakeChecked(self.chain,self.evidence)),
            patch.object(e.snapshot,"_snapshot",return_value={"ordered_inputs":"0x"+self.ordered.hex(),"nonce":4,"block_number":1200}),
            patch.object(e.deposit,"_wait_new_receipt",side_effect=lambda node,digest:self.chain.rows[digest]),
            patch.object(e.deposit,"_receipt_result",side_effect=lambda node,digest:self.chain.rows[digest])]
        for obj in patches: obj.start(); self.addCleanup(obj.stop)
    def observed(self,node,result,digest,ordered):
        self.assertEqual(json.loads((self.evidence/"publication-a-tx.json").read_bytes()),result)
        return {"scope":"provisional", "publication_id":"0x"+"22"*32}

    def test_wrong_derived_issuance_halts_before_signing_or_node_access(self):
        with patch.object(e.witness,"export_verified",return_value=b"wrong issuance"), \
             patch.object(e,"_intent") as intent, patch.object(e.native,"load_pinned_runner") as load:
            with self.assertRaisesRegex(ValueError,"wrong verified issuance digest"):
                e.execute(Path("bundle"))
            intent.assert_not_called(); load.assert_not_called()
        self.assertFalse((self.evidence/"publication-a-intent.json").exists())

    def test_one_send_and_read_only_recovery(self):
        with patch.object(e,"_observe",side_effect=self.observed):
            self.assertIn("provisional",e.execute(Path("bundle"))["scope"])
            e.execute(Path("bundle"))
        self.assertEqual(len(self.chain.sends),1)

    def test_uncertain_send_never_rebroadcasts(self):
        self.chain.fail=True
        with self.assertRaises(RuntimeError): e.execute(Path("bundle"))
        self.assertTrue((self.evidence/"publication-a-intent.json").exists())
        with self.assertRaises(KeyError): e.execute(Path("bundle"))
        self.assertEqual(len(self.chain.sends),1)

    def test_reverted_receipt_persisted_before_halt(self):
        send=FakeChain.batch
        def reverted(chain,calls):
            result=send(chain,calls); chain.rows[chain.sends[-1]]["receipt"]["status"]="0x0"; return result
        with patch.object(FakeChain,"batch",reverted),patch.object(e,"_observe") as observe:
            for _ in range(2):
                with self.assertRaisesRegex(ValueError,"publication reverted"): e.execute(Path("bundle"))
                self.assertEqual(json.loads((self.evidence/"publication-a-tx.json").read_bytes())["receipt"]["status"],"0x0")
            observe.assert_not_called()
        self.assertEqual(len(self.chain.sends),1)

    def test_mismatched_saved_result_or_preflight_never_resends(self):
        with patch.object(e,"_observe",side_effect=ValueError("fail")):
            with self.assertRaises(ValueError): e.execute(Path("bundle"))
        (self.evidence/"publication-a-tx.json").write_text("{}")
        with self.assertRaises(ValueError): e.execute(Path("bundle"))
        self.assertEqual(len(self.chain.sends),1)
        path=self.evidence/"publication-a-preflight.json"; path.write_bytes(path.read_bytes()+b" ")
        with self.assertRaises(ValueError): e.execute(Path("bundle"))
        self.assertEqual(len(self.chain.sends),1)

    def test_observe_requires_singleton_and_exact_publication_words(self):
        digest="0x"+"77"*32; height=1200; timestamp=1_700_000_000
        pid=e._publication_id(self.ordered,height,timestamp)
        block={"hash":"0x"+"11"*32,"parentHash":"0x"+"22"*32,"number":hex(height),
            "timestamp":hex(timestamp),"transactions":[digest]}
        parent={"hash":block["parentHash"],"number":hex(height-1)}
        payload=e.core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",self.ordered,2,bytes(32),7,0)
        tx={"hash":digest,"blockHash":block["hash"],"blockNumber":hex(height),"transactionIndex":"0x0",
            "from":self.signer.address,"to":e.native.DEPOSIT_INBOX,"nonce":"0x4","chainId":"0x2a",
            "value":"0x0","input":payload,"gas":hex(10_000_000),"gasPrice":hex(20_000_000_000)}
        receipt={"transactionHash":digest,"blockHash":block["hash"],"blockNumber":hex(height),
            "transactionIndex":"0x0","from":self.signer.address,"to":e.native.DEPOSIT_INBOX,"status":"0x1","logs":[]}
        result={"hash":digest,"transaction":tx,"receipt":receipt}
        packed=7|(2<<64)|(2<<136)
        words=[self.ordered,bytes(32),e.core.evm_word(packed),e.core.evm_word(2),
            e.core.evm_word(height),e.core.evm_word(timestamp),e.core.evm_word(height-2)]
        types=["bytes32","bytes32","uint64","uint64","uint8","uint64","uint64","uint256","uint256","uint256"]
        values=(self.ordered,bytes(32),7,2,0,2,2,height,timestamp,height-2)
        class Node:
            def __init__(self): self.words=list(words); self.final="substrate"
            def rpc(self,method,*args):
                if method == "eth_getBlockByHash": return block if args[0] == block["hash"] else parent
                raise AssertionError(method)
            def batch(self,calls):
                vals=["0x"+v.hex() if i != 1 else None for i,v in enumerate(self.words)]
                vals += ["0x"+e.core.encode(types,values).hex(),self.final]
                return [{"jsonrpc":"2.0","id":i,"result":v} for i,v in enumerate(vals)]
        node=Node()
        mapped={"substrate_parent":"parent-substrate","transaction_hashes":[digest]}
        def mapping(node,number,evm): return ("substrate",mapped) if number==height else ("parent-substrate",{})
        with patch.object(e.deposit,"_mapped_block",side_effect=mapping):
            observed=e._observe(node,result,digest,self.ordered)
            self.assertEqual(observed["publication_id"],"0x"+pid.hex())
            node.words[2]=bytes(32)
            with self.assertRaises(ValueError): e._observe(node,result,digest,self.ordered)
            node.words[2]=words[2]; node.final="reorg"
            with self.assertRaises(ValueError): e._observe(node,result,digest,self.ordered)
            node.final="substrate"; receipt["logs"]=[{}]
            with self.assertRaises(ValueError): e._observe(node,result,digest,self.ordered)
            receipt["logs"]=[]; block["transactions"].append("0x"+"88"*32)
            with self.assertRaises(ValueError): e._observe(node,result,digest,self.ordered)

    def test_orphan_or_immature_state_never_signs(self):
        (self.evidence/"publication-a-tx.json").touch()
        with self.assertRaises(ValueError): e.execute(Path("bundle"))
        (self.evidence/"publication-a-tx.json").unlink()
        with patch.object(e.snapshot,"_snapshot",return_value={"ordered_inputs":"0x"+self.ordered.hex(),"nonce":4,"block_number":1191}):
            with self.assertRaises(ValueError): e.execute(Path("bundle"))
        self.assertEqual(self.chain.sends,[])

if __name__ == "__main__": unittest.main()
