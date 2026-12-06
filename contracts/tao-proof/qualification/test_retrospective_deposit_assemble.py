# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mock-only offline assembly tests. No production proof authentication."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import retrospective_deposit_assemble as a

class AssemblyTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        base=Path(self.tmp.name).resolve()
        self.cap=base/"capture"; self.ev=base/"evidence"; self.st=base/"stages"; self.raw=base/"raw"
        for p in (self.cap,self.ev,self.st,self.raw): p.mkdir()
        (self.cap/"capture.json").write_text(json.dumps({"genesis":a.core.L1_GENESIS,"finalized_number":2000,
            "finalized_head":"0x"+"ee"*32}))
        (self.cap/"export.bin").write_bytes(b"synthetic-not-a-justification")
        (self.ev/"deployment.json").write_bytes(b"fake-manifest")
        self.hashes=["0x"+"11"*32,"0x"+"22"*32]
        stage_entries={}; raw_entries=[]; self.stage_proof=None; self.raw_proof=None
        def save_raw(name,obj,at):
            data=json.dumps(obj).encode(); (self.raw/name).write_bytes(data)
            raw_entries.append({"file":name,"at":at,"sha256":hashlib.sha256(data).hexdigest()})
        for i,height in enumerate((1050,1054)):
            txhash=self.hashes[i]; parent="0x"+("33" if i==0 else "44")*32
            evm="0x"+("55" if i==0 else "66")*32
            payload=b"\x01"+bytes.fromhex(evm[2:])+b"\x04"+bytes.fromhex(txhash[2:])
            log="0x"+(b"\x04fron"+((len(payload)<<2)|1).to_bytes(2,"little")+payload).hex()
            header={"parentHash":parent,"number":hex(height),"stateRoot":"0x"+"77"*32,
                "extrinsicsRoot":"0x"+"88"*32,"digest":{"logs":[log]}}
            scale=a.mapping._pinned_encoder()(header)
            block="0x"+hashlib.blake2b(scale,digest_size=32).hexdigest()
            journal={"hash":txhash,"receipt":{"blockNumber":hex(height),"blockHash":evm},"transaction":{}}
            obs={"index":i,"result":journal,"substrate_mapping":{"number":height,
                "transaction_hashes":[txhash],"ethereum_hash":evm,"substrate_hash":block,"substrate_parent":parent}}
            (self.ev/f"deposit-{i}-intent.json").write_text(json.dumps({"fixture":i}))
            (self.ev/f"deposit-{i}-tx.json").write_text(json.dumps(journal))
            (self.ev/f"deposit-{i}-observation.json").write_text(json.dumps(obs))
            save_raw(f"block{height}-block.json",{"result":{"block":{"header":header,"extrinsics":["0x00","0x01","0x02"]}}},None)
            for prefix,at in (("parent",parent),("block",block)):
                stage=f"{prefix}{height}"; (self.st/stage).mkdir(); records={}
                for name,key in a.bundle._keys().items():
                    value=json.dumps({"key":key,"result":{"at":at,"proof":["0x01"]}}).encode()
                    dest=self.st/stage/(name+".json"); dest.write_bytes(value)
                    records[name]={"key":key,"sha256":hashlib.sha256(value).hexdigest()}
                    if self.stage_proof is None: self.stage_proof=dest
                stage_entries[stage]={"block":at,"files":records}
                for kind,key in (("code",a.receipt.CODE_KEY),("pending",a.receipt.PENDING_KEY)):
                    fname=f"{prefix}{height}-{kind}.json"
                    save_raw(fname,{"key":key,"result":{"at":at,"proof":["0x01"]}},at)
                    if self.raw_proof is None: self.raw_proof=self.raw/fname
            save_raw(f"block{height}-receipts.json",{"key":a.receipt.REC_KEY,
                "result":{"at":block,"proof":["0x01"]}},block)
        (self.st/"manifest.json").write_text(json.dumps({"stages":stage_entries}))
        (self.raw/"manifest.json").write_text(json.dumps({"files":raw_entries}))
        patches=[patch.object(a.outcome,"MANIFEST_SHA256",hashlib.sha256(b"fake-manifest").hexdigest()),
                 patch.object(a,"STAGE_MANIFEST_SHA256",hashlib.sha256((self.st/"manifest.json").read_bytes()).hexdigest()),
                 patch.object(a,"RAW_MANIFEST_SHA256",hashlib.sha256((self.raw/"manifest.json").read_bytes()).hexdigest()),
                 patch.object(a.native,"verify_signed_deposit_intent",side_effect=lambda b,**kw:self.hashes[kw["nonce"]-2])]
        for p in patches:p.start(); self.addCleanup(p.stop)
    def assemble(self): return a.assemble(self.cap,self.ev,self.st,self.raw)
    def test_assembles_exact_proofs_without_claiming_authentication(self):
        files,report=self.assemble()
        self.assertEqual(len([n for n in files if "-proofs/" in n]),168)
        self.assertEqual(files["parent-proofs/alith_alias.json"],(self.st/"parent1050/alith_alias.json").read_bytes())
        self.assertEqual(files["deposit-0-intent.json"],(self.ev/"deposit-0-intent.json").read_bytes())
        self.assertIn("UNVERIFIED",report["scope"])
        ev=json.loads(files["receipt-0.json"])
        self.assertEqual(ev["allowed_transaction_hashes"],[self.hashes[0]])
        self.assertEqual(ev["parent_code_proof"]["at"],"0x"+"33"*32)
    def test_mutated_proof_or_raw_capture_rejected(self):
        self.stage_proof.write_bytes(b"{}")
        with self.assertRaises(ValueError): self.assemble()
    def test_mutated_raw_capture_rejected(self):
        self.raw_proof.write_bytes(b"{}")
        with self.assertRaises(ValueError): self.assemble()
    def test_altered_and_rehashed_manifest_is_rejected(self):
        for manifest, proof, kind in ((self.st/"manifest.json",self.stage_proof,"stage"),
                                       (self.raw/"manifest.json",self.raw_proof,"raw")):
            original=manifest.read_bytes(); old=proof.read_bytes(); changed=old+b" "
            proof.write_bytes(changed); data=json.loads(original)
            if kind == "stage":
                for item in data["stages"].values():
                    if item["block"] == json.loads(old)["result"]["at"]:
                        name=proof.stem
                        if name in item["files"]: item["files"][name]["sha256"]=hashlib.sha256(changed).hexdigest()
            else:
                for item in data["files"]:
                    if item["file"]==proof.name: item["sha256"]=hashlib.sha256(changed).hexdigest()
            manifest.write_text(json.dumps(data))
            with self.subTest(kind=kind), self.assertRaises(ValueError): self.assemble()
            proof.write_bytes(old); manifest.write_bytes(original)

    def test_symlinked_input_files_and_ancestors_rejected(self):
        for path in (self.cap/"capture.json", self.ev/"deposit-0-intent.json", self.stage_proof, self.raw_proof,
                     self.st/"manifest.json", self.raw/"manifest.json"):
            data=path.read_bytes(); target=path.with_name(path.name+"-target"); target.write_bytes(data)
            path.unlink(); path.symlink_to(target)
            with self.subTest(path=path), self.assertRaises(OSError): self.assemble()
            path.unlink(); path.write_bytes(data)
        for path in (self.cap,self.ev,self.st,self.raw):
            link=path.parent/(path.name+"-link"); link.symlink_to(path,target_is_directory=True)
            args=[self.cap,self.ev,self.st,self.raw]; args[args.index(path)]=link
            with self.subTest(directory=path), self.assertRaises(OSError): a.assemble(*args)

    def test_missing_evidence_or_early_capture_rejected(self):
        path=self.cap/"capture.json"; meta=json.loads(path.read_text()); meta["finalized_number"]=1024
        path.write_text(json.dumps(meta))
        with self.assertRaises(ValueError): self.assemble()
        (self.ev/"deposit-0-intent.json").unlink()
        with self.assertRaises(FileNotFoundError): self.assemble()

if __name__ == "__main__": unittest.main()
