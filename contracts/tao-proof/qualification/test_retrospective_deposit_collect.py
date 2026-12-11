# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mock-only collector tests; no node, signatures, or proof verification."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import retrospective_deposit_collect as collect

class MockNode:
    def __init__(self,journals,blocks,headers,wrong_proof=False):
        self.journals=journals; self.blocks=blocks; self.headers=headers
        self.wrong_proof=wrong_proof; self.calls=[]
    def rpc(self,method,*args):
        self.calls.append((method,args))
        if method == "eth_getTransactionByHash": return self.journals[args[0]]["transaction"]
        if method == "eth_getTransactionReceipt": return self.journals[args[0]]["receipt"]
        if method == "chain_getBlockHash": return self.blocks[args[0]]
        if method == "chain_getBlock": return {"block":{"header":self.headers[args[0]],"extrinsics":["0xaa","0xbb","0xcc"]}}
        if method == "state_getReadProof": return {"at":"0xwrong" if self.wrong_proof else args[1],"proof":["0x01"]}
        raise AssertionError("unexpected/non-read-only RPC " + method)

class CollectorTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.evidence=self.root/"evidence"; self.evidence.mkdir()
        self.capture=self.root/"capture"; self.capture.mkdir()
        (self.capture/"capture.json").write_text(json.dumps({"genesis":collect.core.L1_GENESIS,
            "finalized_head":"0x"+"aa"*32,"finalized_number":2000}))
        (self.capture/"export.bin").write_bytes(b"synthetic-not-a-proof")
        self.manifest=self.evidence/"deployment.json"; self.manifest.write_bytes(b"fake-manifest")
        self.hashes=["0x"+"11"*32,"0x"+"22"*32]; self.headers={}; self.blocks={}; self.journals={}
        for i,height in enumerate((1050,1054)):
            txhash=self.hashes[i]
            payload=b"\x01"+bytes.fromhex("77"*32)+b"\x04"+bytes.fromhex(txhash[2:])
            log="0x"+(b"\x04fron"+((len(payload)<<2)|1).to_bytes(2,"little")+payload).hex()
            header={"parentHash":"0x"+("33" if i == 0 else "44")*32,
                "number":hex(height),"stateRoot":"0x"+"55"*32,"extrinsicsRoot":"0x"+"66"*32,
                "digest":{"logs":[log]}}
            block="0x"+hashlib.blake2b(collect.mapping._pinned_encoder()(header),digest_size=32).hexdigest()
            self.headers[block]=header; self.blocks[height]=block
            journal={"hash":txhash,"transaction":{"hash":txhash},
                "receipt":{"transactionHash":txhash,"blockNumber":hex(height),"blockHash":"0x"+"77"*32}}
            self.journals[txhash]=journal
            (self.evidence/f"deposit-{i}-intent.json").write_text(json.dumps({"fixture":i}))
            (self.evidence/f"deposit-{i}-tx.json").write_text(json.dumps(journal))
        self.node=MockNode(self.journals,self.blocks,self.headers)
        self.patches=[patch.object(collect.outcome,"MANIFEST_SHA256",hashlib.sha256(b"fake-manifest").hexdigest()),
            patch.object(collect.native,"verify_signed_deposit_intent",side_effect=self.hashes)]
        for item in self.patches: item.start(); self.addCleanup(item.stop)
    def run_capture(self):
        return collect.collect(self.node,self.capture,self.evidence,self.manifest)
    def test_collects_exact_inventory_without_writes_or_sends(self):
        files,report=self.run_capture()
        self.assertEqual(len([x for x in files if "-proofs/" in x]),168)
        self.assertEqual(files["manifest.json"],self.manifest.read_bytes())
        self.assertEqual(files["deposit-0-intent.json"],(self.evidence/"deposit-0-intent.json").read_bytes())
        self.assertIn("UNVERIFIED",report["scope"])
        self.assertEqual(report["input_sha256"]["finality/export.bin"],hashlib.sha256(b"synthetic-not-a-proof").hexdigest())
        self.assertEqual(set(name for name,_ in self.node.calls),{"eth_getTransactionByHash","eth_getTransactionReceipt",
            "chain_getBlockHash","chain_getBlock","state_getReadProof"})
        out=self.root/"bundle"; collect.write_new(out,files,report)
        self.assertEqual((out/"deposit-1-tx.json").read_bytes(),files["deposit-1-tx.json"])
        with self.assertRaises(FileExistsError): collect.write_new(out,files,report)
    def test_missing_journal_no_rpc_and_bad_proof_fails(self):
        (self.evidence/"deposit-1-intent.json").unlink()
        with self.assertRaises(FileNotFoundError): self.run_capture()
        self.assertEqual(self.node.calls,[])
        (self.evidence/"deposit-1-intent.json").write_text("{}")
        self.node.wrong_proof=True
        with self.assertRaises(ValueError): self.run_capture()
    def test_output_symlink_rejected_without_touching_target(self):
        target=self.root/"target"; target.mkdir()
        link=self.root/"link"; link.symlink_to(target,target_is_directory=True)
        with self.assertRaises(ValueError): collect.write_new(link,{}, {})
        self.assertEqual(list(target.iterdir()),[])
        dangling=self.root/"dangling"; dangling.symlink_to(self.root/"missing",target_is_directory=True)
        with self.assertRaises(ValueError): collect.write_new(dangling,{}, {})

    def test_fsync_failure_leaves_unverified_directory(self):
        out=self.root/"partial"
        with patch.object(collect.os,"fsync",side_effect=OSError("disk failure")):
            with self.assertRaises(OSError): collect.write_new(out,{"some.json":b"x"},{})
        self.assertTrue(out.is_dir())
        self.assertFalse((out/"capture-summary.json").exists())

    def test_duplicate_frontier_log_rejected(self):
        header=self.headers[self.blocks[1050]]
        header["digest"]["logs"].append(header["digest"]["logs"][0])
        with self.assertRaises(ValueError): self.run_capture()

    def test_justification_before_deposits_is_rejected(self):
        path=self.capture/"capture.json"; meta=json.loads(path.read_text()); meta["finalized_number"]=1024
        path.write_text(json.dumps(meta))
        with self.assertRaises(ValueError): self.run_capture()

if __name__ == "__main__": unittest.main()
