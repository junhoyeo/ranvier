# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pure receipt-policy binding controls; not a trie/finality test."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
import native_deployment_receipt as receipt

class DeploymentReceiptTest(unittest.TestCase):
    def test_receipt_identity_status_and_logs_are_all_required(self):
        block="0x"+"11"*32; parent="0x"+"22"*32; tx="0x"+"33"*32; evm="0x"+"44"*32
        good={"block_hash":block,"parent_hash":parent,"transaction_hash":tx,"ethereum_block_hash":evm,
            "substrate_index":2,"ethereum_index":0,"status":1,"logs":[]}
        receipt.check_result(good,block,parent,tx,evm)
        for field,value in [("block_hash",parent),("parent_hash",block),("transaction_hash",block),
                            ("ethereum_block_hash",parent),("substrate_index",1),("ethereum_index",1),
                            ("status",0),("logs",[{}])]:
            bad=copy.deepcopy(good); bad[field]=value
            with self.assertRaises(ValueError,msg=field): receipt.check_result(bad,block,parent,tx,evm)

    def test_receipt_verifier_receives_snapshot_export_and_input(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            source=Path(tmp)/"export.bin"; source.write_bytes(b"original-export")
            export_bytes=source.read_bytes()
            evidence={"export":str(source),"receipt_proof":{"at":"original","proof":["0x01"]}}
            def fake(args, **kwargs):
                source.write_bytes(b"replacement-export")
                evidence["receipt_proof"]["at"] = "replacement"
                self.assertEqual(Path(args[-2]).read_bytes(),b"pinned-verifier")
                snapshot=json.loads(Path(args[-1]).read_bytes())
                self.assertEqual(snapshot["export"],"export.bin")
                self.assertEqual((Path(kwargs["cwd"])/snapshot["export"]).read_bytes(),b"original-export")
                self.assertEqual(snapshot["receipt_proof"]["at"],"original")
                return json.dumps({"status":1})
            with patch.object(receipt.subprocess,"check_output",side_effect=fake):
                result,input_bytes=receipt.verify_snapshot(b"pinned-verifier",evidence,export_bytes)
                self.assertEqual(result["status"],1)
                self.assertEqual(json.loads(input_bytes)["receipt_proof"]["at"],"original")

    def test_proof_key_and_at_must_match(self):
        block="0x"+"11"*32
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"proof.json"
            path.write_text(json.dumps({"key":receipt.REC_KEY,"result":{"at":block,"proof":["0x00"]}}))
            self.assertEqual(receipt.proof(path,receipt.REC_KEY,block)["at"],block)
            with self.assertRaises(ValueError): receipt.proof(path,receipt.CODE_KEY,block)
            with self.assertRaises(ValueError): receipt.proof(path,receipt.REC_KEY,"0x"+"22"*32)

if __name__ == "__main__": unittest.main()
