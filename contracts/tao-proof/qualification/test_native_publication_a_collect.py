# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mock-only A collector tests; no live chain or authenticated proofs."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import native_publication_a_collect as a

class Node:
    def __init__(self,tx,receipt,evm,block,header):
        self.tx=tx; self.receipt=receipt; self.evm=evm; self.block=block; self.header=header; self.calls=[]; self.bad_proof=False
    def rpc(self,name,*args):
        self.calls.append(name)
        if name=="eth_getTransactionByHash":return self.tx
        if name=="eth_getTransactionReceipt":return self.receipt
        if name=="eth_getBlockByHash":return self.evm
        if name=="chain_getBlockHash":return self.block
        if name=="chain_getBlock":return {"block":{"header":self.header,"extrinsics":["0xaa","0xbb","0xcc"]}}
        if name=="state_getReadProof":return {"at":"0xbad" if self.bad_proof else args[1],"proof":["0x01"]}
        raise AssertionError("unexpected RPC " + name)

class ACollectorTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); root=Path(self.tmp.name).resolve()
        self.cap=root/"capture"; self.ev=root/"evidence"; self.db=root/"deposit"
        for p in (self.cap,self.ev,self.db):p.mkdir()
        (self.cap/"capture.json").write_text(json.dumps({"genesis":a.core.L1_GENESIS,"finalized_head":"0x"+"88"*32,"finalized_number":2000}))
        (self.cap/"export.bin").write_bytes(b"not-a-justification")
        for i,height in enumerate((1188,1190)):
            (self.db/f"deposit-{i}-tx.json").write_text(json.dumps({"receipt":{"blockNumber":hex(height)}}))
        payload,_,_=a.core.deposit_input([(a.core.OWNER,a.outcome.ALITH_ACCOUNT,100_000),
            (a.core.SPONSOR,a.outcome.ALITH_ACCOUNT,1_000_000_000)])
        ordered=hashlib.sha3_256(payload).digest(); txhash="0x"+"11"*32; evmhash="0x"+"33"*32
        parent="0x"+"44"*32; height=1200; timestamp=1800000000
        tx={"hash":txhash}; receipt={"transactionHash":txhash,"blockNumber":hex(height),"blockHash":evmhash,"status":"0x1","logs":[]}
        journal={"hash":txhash,"transaction":tx,"receipt":receipt}
        p={"chain_id":42,"inbox":a.outcome.INBOX,"ordered_inputs":"0x"+ordered.hex(),"input_count":2,
            "predecessor":"0x"+"00"*32,"epoch":7,"mode":0,"visible_count":2,"eligible_count":2,
            "height":height,"timestamp":timestamp,"cutoff":height-2}
        words=a.core.publication_words(p)
        candidate=a.pre.candidate(p,ordered,[1188,1190],bytes(32),[None if w==bytes(32) else w for w in words])
        data=b"\x01"+bytes.fromhex(evmhash[2:])+b"\x04"+bytes.fromhex(txhash[2:])
        log="0x"+(b"\x04fron"+((len(data)<<2)|1).to_bytes(2,"little")+data).hex()
        header={"parentHash":parent,"number":hex(height),"stateRoot":"0x"+"55"*32,
            "extrinsicsRoot":"0x"+"66"*32,"digest":{"logs":[log]}}
        block="0x"+hashlib.blake2b(a.mapping._pinned_encoder()(header),digest_size=32).hexdigest()
        mapped=a.mapping.map_header(header,block,evmhash)
        evm={"hash":evmhash,"number":hex(height),"timestamp":hex(timestamp)}
        obs={"result":journal,"ordered_inputs":"0x"+ordered.hex(),"block":evm,"substrate_mapping":mapped,
            "substrate_parent":parent,"publication_id":candidate["publication_id"],"storage_keys":candidate["storage_keys"],
            "storage_words":["0x"+w.hex() for w in words]}
        (self.ev/"publication-a-intent.json").write_bytes(b"synthetic-intent")
        (self.ev/"publication-a-tx.json").write_text(json.dumps(journal))
        (self.ev/"publication-a-observation.json").write_text(json.dumps(obs))
        self.node=Node(tx,receipt,evm,block,header)
        patcher=patch.object(a.pre,"check_journal",return_value=txhash); patcher.start(); self.addCleanup(patcher.stop)
    def collect(self): return a.collect(self.node,self.cap,self.ev,self.db)
    def test_exact_inventory_and_read_only(self):
        files,report=self.collect()
        self.assertEqual(len([x for x in files if x.startswith(("parent-proofs/","post-proofs/"))]),84)
        self.assertEqual(len([x for x in files if x.startswith("publication-proofs/")]),7)
        self.assertEqual(files["intent.json"],b"synthetic-intent")
        self.assertIn("UNVERIFIED",report["scope"])
        self.assertEqual(json.loads(files["publication.json"])["timestamp"],1800000000)
        self.assertEqual(set(self.node.calls),{"eth_getTransactionByHash","eth_getTransactionReceipt",
            "eth_getBlockByHash","chain_getBlockHash","chain_getBlock","state_getReadProof"})
    def test_missing_early_or_bad_proof_fail(self):
        (self.ev/"publication-a-intent.json").unlink()
        with self.assertRaises(FileNotFoundError):self.collect()
        self.assertEqual(self.node.calls,[])
        (self.ev/"publication-a-intent.json").write_bytes(b"synthetic-intent")
        meta_path=self.cap/"capture.json"; meta=json.loads(meta_path.read_text()); meta["finalized_number"]=1024
        meta_path.write_text(json.dumps(meta))
        with self.assertRaises(ValueError):self.collect()
        meta["finalized_number"]=2000; meta_path.write_text(json.dumps(meta)); self.node.bad_proof=True
        with self.assertRaises(ValueError):self.collect()
    def test_mutated_stored_word_or_id_fails(self):
        path=self.ev/"publication-a-observation.json"; original=json.loads(path.read_text())
        for key,value in (("publication_id","0x"+"00"*32),("storage_words",["0x"+"00"*32]*7)):
            changed=dict(original,**{key:value}); path.write_text(json.dumps(changed))
            with self.subTest(key=key), self.assertRaises(ValueError):self.collect()
        path.write_text(json.dumps(original))

if __name__ == "__main__": unittest.main()
