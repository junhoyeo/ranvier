# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mock and synthetic checks only; no complete proof fixture or chain access."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import native_submission_a_evidence as a

class SubmissionEvidenceTest(unittest.TestCase):
    def test_missing_capture_or_bundle_fails(self):
        with tempfile.TemporaryDirectory() as t:
            t=Path(t).resolve()
            with self.assertRaises(FileNotFoundError): a.verify(t,t,t,t)
            with self.assertRaises(FileNotFoundError): a.assemble(t,t,t,t,t,t)
    def test_independently_pinned_manifest(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve(); (root/"manifest.json").write_text('{"files":[]}')
            with self.assertRaises(ValueError):a._manifest(root,"00"*32)
            target=root/"target";target.write_bytes((root/"manifest.json").read_bytes())
            (root/"manifest.json").unlink();(root/"manifest.json").symlink_to(target)
            with self.assertRaises(OSError):a._manifest(root,"00"*32)
    def test_event_exactness(self):
        evm="0x"+"45"*32; event=a.expected_event()
        claimed={"blockHash":evm,"blockNumber":hex(2414),"transactionIndex":"0x0"}
        log=dict(event,removed=False,transactionHash=a.TX,blockHash=evm,blockNumber=hex(2414),transactionIndex="0x0")
        claimed["logs"]=[log]
        result={"block_hash":a.BLOCK,"parent_hash":a.PARENT,"transaction_hash":a.TX,
            "ethereum_block_hash":evm,"ethereum_index":0,"substrate_index":2,"status":1,"logs":[event]}
        a.check_receipt(result,claimed)
        for key,value in (("status",0),("block_hash","0x00"),("parent_hash","0x00"),
                ("transaction_hash","0x00"),("ethereum_index",1),("logs",[])):
            changed=copy.deepcopy(result);changed[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):a.check_receipt(changed,claimed)
        for key,value in (("address","0x00"),("topics",[]),("data","0x"),("removed",True)):
            changed=copy.deepcopy(claimed);changed["logs"][0][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):a.check_receipt(result,changed)
    def test_state_slots_and_nonce(self):
        before={name:None for name in a.deposits._keys()}; before["vault_slot_9"]=a.core.GENESIS
        account=bytearray(56);account[:4]=(5).to_bytes(4,"little");before["alith_account"]=bytes(account)
        after=dict(before)
        for index,value in a.expected_slots().items():after[f"vault_slot_{index}"]=value
        account[:4]=(6).to_bytes(4,"little");after["alith_account"]=bytes(account)
        a.check_state(before,after)
        for index in range(11):
            bad=dict(after);bad[f"vault_slot_{index}"]=b"bad"
            with self.subTest(slot=index),self.assertRaises(ValueError):a.check_state(before,bad)
        bad=dict(after);bad["vault_account"]=b"changed"
        with self.assertRaises(ValueError):a.check_state(before,bad)
        account[:4]=(7).to_bytes(4,"little");bad=dict(after,alith_account=bytes(account))
        with self.assertRaises(ValueError):a.check_state(before,bad)
    def test_boundary_key_derivation(self):
        keys=a.boundary_keys(); self.assertEqual(len(keys),8)
        self.assertEqual(keys["boundary_0"],"0x1da53b775b270400e7e61ed5cbc5a146ab1160471b1418779239ba8e2b847e424a27d0a6a8a54b048460e2526b17a5e2970951a12f975e6762482aca81e57d5a2a4e73f449ac837cae6cb1d61f2bee900d35da8e17bc176d2408558f6e4111feebc3cab4e16b63e967be91cde721f4c8a488b552")

if __name__ == "__main__":unittest.main()
