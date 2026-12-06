# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic B source assembly tests; no real evidence or cryptography."""
import hashlib
import json
import unittest
from unittest.mock import patch
import native_publication_b_assemble as a
from test_native_publication_b_evidence import BScaffoldTest

class AssemblyTest(BScaffoldTest):
    def setUp(self):
        super().setUp();root=self.cap.parent
        self.stage=root/"stage";self.raw=root/"raw";self.mapping_dir=root/"mapping"
        for d in (self.stage,self.raw,self.mapping_dir):d.mkdir()
        block=self.node.block; parent=self.node.header["parentHash"]
        stages={}; self.any_stage=None
        for label,at in (("parent2637",parent),("block2637",block)):
            d=self.stage/label;d.mkdir(); rows={}
            for name,key in a.deposits._keys().items():
                raw=json.dumps({"key":key,"result":{"at":at,"proof":["0x01"]}}).encode()
                file=d/(name+".json");file.write_bytes(raw);self.any_stage=file
                rows[name]={"key":key,"sha256":hashlib.sha256(raw).hexdigest()}
            stages[label]={"block":at,"files":rows}
        (self.stage/"manifest.json").write_text(json.dumps({"stages":stages}))
        rows=[]
        def save(name,obj):
            data=json.dumps(obj).encode();(self.raw/name).write_bytes(data)
            rows.append({"file":name,"sha256":hashlib.sha256(data).hexdigest()})
        save("block2637-block.json",{"result":{"block":{"header":self.node.header,"extrinsics":["0xaa","0xbb","0xcc"]}}})
        for prefix,at in (("parent2637",parent),("block2637",block)):
            for kind,key in (("code",a.receipt.CODE_KEY),("pending",a.receipt.PENDING_KEY)):
                save(prefix+"-"+kind+".json",{"key":key,"result":{"at":at,"proof":["0x01"]}})
        save("block2637-receipts.json",{"key":a.receipt.REC_KEY,"result":{"at":block,"proof":["0x01"]}})
        (self.raw/"manifest.json").write_text(json.dumps({"files":rows}))
        obs=json.loads((self.ev/"publication-b-observation.json").read_text()); files={}
        for i,key in enumerate(obs["storage_keys"]):
            name=f"slot-{i}.json";data=json.dumps({"key":key,"result":{"at":block,"proof":["0x01"]}}).encode()
            (self.mapping_dir/name).write_bytes(data);files[name]=hashlib.sha256(data).hexdigest()
        (self.mapping_dir/"manifest.json").write_text(json.dumps({"block":block,"publication_id":obs["publication_id"],"files":files}))
        for name,path in (("STAGE_SHA",self.stage),("RAW_SHA",self.raw),("MAPPING_SHA",self.mapping_dir)):
            mock=patch.object(a,name,hashlib.sha256((path/"manifest.json").read_bytes()).hexdigest());mock.start();self.addCleanup(mock.stop)
    def assemble(self):return a.assemble(self.cap,self.ev,self.stage,self.raw,self.mapping_dir,self.cap,self.cap,self.db,self.cap)
    def test_assembly_provenance_and_inventory(self):
        files,report=self.assemble(); self.assertIn("UNVERIFIED",report["scope"])
        self.assertEqual(len([n for n in files if n.startswith(("parent-proofs/","post-proofs/"))]),84)
        self.assertEqual(len([n for n in files if n.startswith("publication-proofs/")]),7)
        self.assertEqual(files["transactions.bcs"],self.fixture.read_bytes())
    def test_manifest_rehashed_or_symlink_rejected(self):
        proof=self.any_stage;old=proof.read_bytes();proof.write_bytes(old+b" ")
        with self.assertRaises(ValueError):self.assemble()
        manifest=self.stage/"manifest.json"; original=manifest.read_bytes(); altered=json.loads(original)
        altered["stages"][proof.parent.name]["files"][proof.stem]["sha256"]=hashlib.sha256(old+b" ").hexdigest()
        manifest.write_text(json.dumps(altered))
        with self.assertRaises(ValueError):self.assemble()
        proof.write_bytes(old);manifest.write_bytes(original);target=self.stage/"copy.json";target.write_bytes(original)
        manifest.unlink();manifest.symlink_to(target)
        with self.assertRaises(OSError):self.assemble()

if __name__=="__main__":unittest.main()
