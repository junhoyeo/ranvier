# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mock-only provisional preparation tests; no real evidence or guest runs."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import native_publication_a_provisional_reference as p
import native_deposit_outcome as outcome

class ProvisionalTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.root=Path(self.tmp.name)
        self.wdir=self.root/"witness"; self.wdir.mkdir()
        payload,_,_=p.core.deposit_input([(p.core.OWNER,outcome.ALITH_ACCOUNT,100_000),
            (p.core.SPONSOR,outcome.ALITH_ACCOUNT,1_000_000_000)])
        self.verified={"input_sha256":{"x":"a"},"transaction_hashes":["one","two"]}
        report={"bundle_input_sha256":self.verified["input_sha256"],"transaction_hashes":self.verified["transaction_hashes"],
            "elf_sha256":p.witness.ELF_SHA256,"vkey":p.witness.VKEY,"a_post_root":"01"*32,"a_post_version":2}
        (self.wdir/"witness-preparation.json").write_text(json.dumps(report))
        (self.wdir/"issuance-witness.bcs").write_bytes(b"synthetic-witness")
        (self.wdir/"issuance-input.bcs").write_bytes(payload)
        self.outputs=self.root/"native-output.bcs"; self.outputs.write_bytes(b"fake-native-outputs")
        self.obs=self.root/"observation.json"
        self.data={"diagnostic_only":True,"outputs_sha3":hashlib.sha3_256(self.outputs.read_bytes()).hexdigest(),
            "post_root":"01"*32,"post_version":2,"kept_count":2,"alpha_effect_rows":[],"deposit_count":2,
            "deposit_total":1000100000,"deposit_digest":p.witness.PREFIX_2,"post_supply":1000100000}
        self.obs.write_text(json.dumps(self.data))
        patches=[patch.object(p.deposits,"verify",return_value=self.verified),patch.object(p.witness,"export_verified",return_value=payload)]
        for x in patches:x.start();self.addCleanup(x.stop)
    def prepare(self):return p.prepare(self.root,self.root,self.wdir,self.obs,self.outputs)
    def test_exact_observed_context_is_provisional(self):
        files,report=self.prepare()
        self.assertEqual(len(files["expected-public.bin"]),873)
        self.assertEqual(report["publication_id_claim"],"0x"+p.PUB_ID)
        self.assertFalse(report["proof_launch_authorized"]); self.assertFalse(report["submission_authorized"])
        self.assertIn("UNVERIFIED",report["scope"])
    def test_missing_or_inconsistent_native_output_fails(self):
        self.outputs.unlink()
        with self.assertRaises(FileNotFoundError):self.prepare()
        self.outputs.write_bytes(b"changed")
        with self.assertRaises(ValueError):self.prepare()
        self.outputs.write_bytes(b"fake-native-outputs")
        for key,value in (("diagnostic_only",False),("post_root","ff"*32),("deposit_total",1),("kept_count",1)):
            altered=dict(self.data,**{key:value}); self.obs.write_text(json.dumps(altered))
            with self.subTest(key=key), self.assertRaises(ValueError):self.prepare()
        self.obs.write_text(json.dumps(self.data))
        with patch.object(p,"PUB_ID","00"*32), self.assertRaises(ValueError):self.prepare()

if __name__ == "__main__":unittest.main()
