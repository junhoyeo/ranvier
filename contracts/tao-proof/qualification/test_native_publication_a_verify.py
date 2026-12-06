# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mock-only checks; no cryptographic publication bundle or chain evidence."""
import copy
import tempfile
import unittest
from pathlib import Path
import native_publication_a_verify as a

class PublicationVerifierUnitTest(unittest.TestCase):
    def test_report_omits_unvalidated_publication_keys(self):
        fields=("chain_id", "inbox", "ordered_inputs", "predecessor", "epoch", "input_count", "mode",
            "visible_count", "eligible_count", "height", "timestamp", "cutoff")
        supplied={name:i for i,name in enumerate(fields)}
        supplied.update(publication_id="forged", authenticated=True, unrelated="untrusted")
        report=a._report_publication(supplied)
        self.assertEqual(set(report),set(fields))
        self.assertNotIn("publication_id",report)
        self.assertNotIn("authenticated",report)
        self.assertEqual(report["height"],supplied["height"])
        del supplied["timestamp"]
        with self.assertRaises(KeyError): a._report_publication(supplied)

    def test_missing_bundle_fails_before_verification(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(FileNotFoundError):
            a.verify(Path(tmp),Path(tmp),Path(tmp))
    def test_receipt_bindings_and_no_logs(self):
        tx="0x"+"01"*32; block="0x"+"02"*32; evm="0x"+"03"*32
        ev={"block_hash":block,"extrinsic_index":2}
        claimed={"blockHash":evm,"transactionIndex":"0x0","logs":[]}
        result={"block_hash":block,"transaction_hash":tx,"substrate_index":2,
            "ethereum_block_hash":evm,"ethereum_index":0,"status":1,"logs":[]}
        a._receipt(result,ev,claimed,tx)
        for key,value in (("block_hash","0x00"),("transaction_hash","0x00"),
                ("substrate_index",3),("ethereum_block_hash","0x00"),
                ("ethereum_index",1),("status",0),("logs",[{"address":"0x00"}])):
            changed=copy.deepcopy(result); changed[key]=value
            with self.subTest(field=key), self.assertRaises(ValueError): a._receipt(changed,ev,claimed,tx)
        with self.assertRaises(ValueError): a._receipt(result,ev,dict(claimed,logs=[{}]),tx)
    def test_signer_nonce_and_account_metadata(self):
        original=bytearray(56); original[:4]=(4).to_bytes(4,"little"); original[8]=1
        after=bytearray(original); after[:4]=(5).to_bytes(4,"little"); after[16]=3
        a._accounts(bytes(original),bytes(after))
        for at in (0,8,24,32,40):
            bad=bytearray(after); bad[at] ^= 1
            with self.subTest(offset=at), self.assertRaises(ValueError): a._accounts(bytes(original),bytes(bad))

if __name__ == "__main__": unittest.main()
