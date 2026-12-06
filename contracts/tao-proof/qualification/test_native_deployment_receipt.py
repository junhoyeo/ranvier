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

    def test_proof_key_and_at_must_match(self):
        block="0x"+"11"*32
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"proof.json"
            path.write_text(json.dumps({"key":receipt.REC_KEY,"result":{"at":block,"proof":["0x00"]}}))
            self.assertEqual(receipt.proof(path,receipt.REC_KEY,block)["at"],block)
            with self.assertRaises(ValueError): receipt.proof(path,receipt.CODE_KEY,block)
            with self.assertRaises(ValueError): receipt.proof(path,receipt.REC_KEY,"0x"+"22"*32)

if __name__ == "__main__": unittest.main()
