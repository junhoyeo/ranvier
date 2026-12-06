# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic/mock checks only; no real B, signature or capability proof."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import native_publication_b_evidence as e

class Node:
    def __init__(self,tx,receipt,evm,block,header):
        self.tx=tx;self.receipt=receipt;self.evm=evm;self.block=block;self.header=header;self.calls=[]
    def rpc(self,name,*args):
        self.calls.append(name)
        if name=="eth_getTransactionByHash":return self.tx
        if name=="eth_getTransactionReceipt":return self.receipt
        if name=="eth_getBlockByHash":return self.evm
        if name=="chain_getBlockHash":return self.block
        if name=="chain_getBlock":return {"block":{"header":self.header,"extrinsics":["0xaa","0xbb","0xcc"]}}
        if name=="state_getReadProof":return {"at":args[1],"proof":["0x01"]}
        raise AssertionError("non-read-only RPC "+name)

class BScaffoldTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);root=Path(self.tmp.name).resolve()
        self.cap=root/"capture";self.ev=root/"evidence";self.db=root/"deposits"
        for d in (self.cap,self.ev,self.db):d.mkdir()
        (self.cap/"capture.json").write_text(json.dumps({"genesis":e.core.L1_GENESIS,
            "finalized_head":"0x"+"88"*32,"finalized_number":5000}))
        (self.cap/"export.bin").write_bytes(b"synthetic-export")
        for i,height in enumerate((1188,1190)):
            (self.db/f"deposit-{i}-tx.json").write_text(json.dumps({"receipt":{"blockNumber":hex(height)}}))
        fixture=b"x"*843; self.fixture=root/"transactions.bcs";self.fixture.write_bytes(fixture)
        ordered=hashlib.sha3_256(fixture).digest(); self.ordered=ordered
        self.a_result={"accepted_head":"0x"+e.b.A_HEAD.hex(),"accepted_root":"0x"+e.b.A_ROOT.hex(),"accepted_version":2}
        self.patches=[patch.object(e.b,"B_TRANSACTIONS",self.fixture),
            patch.object(e.b,"APPROVED_B_SHA256",hashlib.sha256(fixture).hexdigest()),
            patch.object(e.b,"APPROVED_B_ORDERED",ordered),
            patch.object(e.accepted_a,"verify",return_value=self.a_result),
            patch.object(e.native,"verify_signed_deposit_intent",return_value="0x"+"11"*32)]
        for x in self.patches:x.start();self.addCleanup(x.stop)
        height=3000;timestamp=1796561000;txhash="0x"+"11"*32;evmhash="0x"+"33"*32;parent="0x"+"44"*32
        p={"chain_id":42,"inbox":e.outcome.INBOX,"ordered_inputs":"0x"+ordered.hex(),"input_count":2,
            "predecessor":"0x"+e.b.A_HEAD.hex(),"epoch":7,"mode":0,"visible_count":2,"eligible_count":2,
            "height":height,"timestamp":timestamp,"cutoff":height-2}
        words=e.core.publication_words(p); self.slots=[None if x==bytes(32) else x for x in words]
        _,pubid,keys=e.candidate(height,timestamp,ordered,e.b.A_HEAD,[1188,1190],self.slots)
        evm={"hash":evmhash,"number":hex(height),"timestamp":hex(timestamp)}
        tx={"hash":txhash};receipt={"transactionHash":txhash,"blockNumber":hex(height),"blockHash":evmhash,"status":"0x1","logs":[]}
        result={"hash":txhash,"transaction":tx,"receipt":receipt}
        payload=b"\x01"+bytes.fromhex(evmhash[2:])+b"\x04"+bytes.fromhex(txhash[2:])
        log="0x"+(b"\x04fron"+((len(payload)<<2)|1).to_bytes(2,"little")+payload).hex()
        header={"parentHash":parent,"number":hex(height),"stateRoot":"0x"+"55"*32,
            "extrinsicsRoot":"0x"+"66"*32,"digest":{"logs":[log]}}
        block="0x"+hashlib.blake2b(e.mapping._pinned_encoder()(header),digest_size=32).hexdigest()
        mapped=e.mapping.map_header(header,block,evmhash)
        obs={"result":result,"ethereum_block":evm,"substrate_mapping":mapped,"substrate_parent":parent,
            "storage_words":["0x"+x.hex() for x in words],"storage_keys":keys,"publication_id":pubid}
        (self.ev/"publication-b-intent.json").write_bytes(b"synthetic-intent")
        (self.ev/"publication-b-tx.json").write_text(json.dumps(result))
        (self.ev/"publication-b-observation.json").write_text(json.dumps(obs))
        self.node=Node(tx,receipt,evm,block,header)
        for name,value in (("OBSERVED_ID",pubid),("OBSERVED_HEIGHT",height),("OBSERVED_TIMESTAMP",timestamp),
                           ("OBSERVED_BLOCK",block),("OBSERVED_PARENT",parent),("OBSERVED_TX",txhash)):
            mocked=patch.object(e,name,value);mocked.start();self.addCleanup(mocked.stop)
    def test_collector_inventory_unverified(self):
        files,report=e.collect(self.node,self.cap,self.ev,self.db,self.cap,self.cap,self.cap)
        self.assertEqual(len([x for x in files if x.startswith(("parent-proofs/","post-proofs/"))]),84)
        self.assertEqual(len([x for x in files if x.startswith("publication-proofs/")]),7)
        self.assertIn("UNVERIFIED",report["scope"])
        self.assertEqual(set(self.node.calls),{"eth_getTransactionByHash","eth_getTransactionReceipt",
            "eth_getBlockByHash","chain_getBlockHash","chain_getBlock","state_getReadProof"})
    def test_capability_gate_and_missing_bundle_fail_closed(self):
        import native_publication_b_capability as capability
        with patch.object(e,"_verify_publication",return_value={}) as verified, \
             patch.object(capability,"EXPORTER_SHA256",None):
            with self.assertRaisesRegex(ValueError,"executable pin unavailable"):
                e.verify(self.cap,self.cap,self.cap,self.cap,self.cap)
            verified.assert_called_once()
        with self.assertRaises(FileNotFoundError):
            e.verify(self.cap,self.cap,self.cap,self.cap,self.cap)
        e.accepted_a.verify.assert_not_called()
    def test_expiry_and_storage_mutations(self):
        for timestamp in (0,e.b.EXPIRY,e.b.EXPIRY+1):
            with self.subTest(timestamp=timestamp),self.assertRaises(ValueError):
                e.candidate(3000,timestamp,self.ordered,e.b.A_HEAD,[1188,1190],self.slots)
        for i in range(7):
            slots=list(self.slots);slots[i]=b"x"*32
            with self.subTest(slot=i),self.assertRaises(ValueError):
                e.candidate(3000,1796561000,self.ordered,e.b.A_HEAD,[1188,1190],slots)
        with self.assertRaises(ValueError):e.candidate(3000,1796561000,self.ordered,bytes(32),[1188,1190],self.slots)
    def test_bad_fixture_or_absent_b_prevents_rpc(self):
        self.fixture.write_bytes(b"bad")
        with self.assertRaises(ValueError):e.collect(self.node,self.cap,self.ev,self.db,self.cap,self.cap,self.cap)
        self.assertEqual(self.node.calls,[])
        self.fixture.write_bytes(b"x"*843);(self.ev/"publication-b-intent.json").unlink()
        with self.assertRaises(FileNotFoundError):e.collect(self.node,self.cap,self.ev,self.db,self.cap,self.cap,self.cap)
        self.assertEqual(self.node.calls,[])

if __name__ == "__main__":unittest.main()
