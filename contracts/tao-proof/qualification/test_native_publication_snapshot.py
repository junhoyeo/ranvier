# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic provisional snapshot tests; never contact a node."""
import copy
import hashlib
import unittest
from pathlib import Path
from unittest.mock import patch
import native_publication_snapshot as p

class FakeNode:
    def __init__(self, values):
        self.values=values; self.nonce=4; self.changed=False; self.batches=[]; self.number=1280
        self.block="0x"+hashlib.blake2b(b"synthetic-header",digest_size=32).hexdigest()
    def rpc(self,method,*args): raise AssertionError("all reads must use the two batches")
    def batch(self,calls):
        self.batches.append(calls)
        answers=[]
        for method,args in calls:
            if method == "chain_getHeader": value={"number":hex(self.number),"stateRoot":"root"}
            elif method == "eth_getBlockByNumber": value={"hash":"evm","number":hex(self.number)}
            elif method == "chain_getBlockHash": value=p.core.L1_GENESIS if args else ("reorg" if self.changed else self.block)
            elif method == "eth_chainId": value="0x2a"
            elif method == "state_getRuntimeVersion": value={"specVersion":498,"stateVersion":1,"transactionVersion":2}
            elif method == "state_getStorage": value=self.values[args[0]]
            elif method == "eth_getTransactionCount": value=hex(self.nonce)
            else: raise AssertionError(method)
            answers.append({"jsonrpc":"2.0","id":len(answers),"result":value})
        return answers

class PublicationSnapshotTest(unittest.TestCase):
    def setUp(self):
        self.keys=p.retrospective._keys()
        values={name:None for name in self.keys}
        for name in ("runtime","verifier_code","vault_code","inbox_code"):
            values[name] = ("synthetic-" + name).encode()
        code_hashes = {name:hashlib.sha256(values[name]).hexdigest()
            for name in ("verifier_code","vault_code","inbox_code")}
        for obj in (patch.object(p.witness.outcome,"CODE_SHA256",code_hashes),
                    patch.object(p.core,"WASM_SHA256",hashlib.sha256(values["runtime"]).hexdigest())):
            obj.start(); self.addCleanup(obj.stop)
        values["vault_slot_9"]=p.core.GENESIS
        values["inbox_slot_0"]=p.core.evm_word(3)
        words=p.core.deposit_words([(p.core.OWNER,p.witness.outcome.ALITH_ACCOUNT,100_000,1188),
            (p.core.SPONSOR,p.witness.outcome.ALITH_ACCOUNT,1_000_000_000,1190)])
        for i in (1,2):
            for j,kind in enumerate(("digest","total","height")):
                values[f"inbox_prefix_{3*i+j}"]=words[f"prefix_{i}_{kind}"]
        signer=bytearray(56); signer[:4]=(4).to_bytes(4,"little")
        vault=bytearray(56); vault[16:24]=(1_000_100_500).to_bytes(8,"little")
        values["alith_account"]=bytes(signer); values["vault_account"]=bytes(vault)
        self.byname=values
        self.verified={"post_snapshot":{"block_hash":"old","state_root":"oldroot","block_number":1190,
            "value_sha256":{name:None if value is None else hashlib.sha256(value).hexdigest()
                for name,value in values.items()}}}
        raw={self.keys[name]:None if value is None else "0x"+value.hex() for name,value in values.items()}
        self.node=FakeNode(raw)
        self.issuance,_,_=p.core.deposit_input([(p.core.OWNER,p.witness.outcome.ALITH_ACCOUNT,100_000),
            (p.core.SPONSOR,p.witness.outcome.ALITH_ACCOUNT,1_000_000_000)])
        for obj in (patch.object(p.mapping,"map_header",side_effect=lambda header,block,evm:{"number":int(header["number"],16)}),
                    patch.object(p.mapping,"_pinned_encoder",return_value=lambda header:b"synthetic-header"),
                    patch.object(p.witness,"export_verified",return_value=self.issuance)):
            obj.start(); self.addCleanup(obj.stop)

    def test_matches_all_verified_values(self):
        result=p._snapshot(self.verified,self.node)
        self.assertEqual(result["ordered_inputs"],"0x"+hashlib.sha3_256(self.issuance).hexdigest())
        self.assertEqual(result["nonce"],4)
        self.assertEqual(len(self.node.batches),2)
        self.assertEqual(self.node.batches[0],[("chain_getHeader",[])])
        self.assertTrue(all(args[1] == self.node.block for method,args in self.node.batches[1] if method == "state_getStorage"))
        self.assertEqual(self.node.batches[1][-1],("chain_getBlockHash",[]))
        self.assertIn("provisional",result["scope"])

    def test_wrong_bundle_derived_issuance_rejected_before_rpc(self):
        with patch.object(p.witness,"export_verified",return_value=b"wrong issuance"):
            with self.assertRaisesRegex(ValueError,"wrong verified issuance digest"):
                p._snapshot(self.verified,self.node)
        self.assertEqual(self.node.batches,[])

    def test_maturity_requires_head_at_least_1192(self):
        for number in (1190,1191):
            self.node.number=number
            with self.subTest(number=number), self.assertRaises(ValueError): p._snapshot(self.verified,self.node)
        self.node.number=1192
        self.assertEqual(p._snapshot(self.verified,self.node)["block_number"],1192)

    def test_missing_inventory_and_changed_storage_fail(self):
        bad=copy.deepcopy(self.verified); bad["post_snapshot"]["value_sha256"].pop("runtime")
        with self.assertRaises(ValueError): p._snapshot(bad,self.node)
        for name in ("runtime","vault_alias","vault_slot_9","inbox_prefix_3","vault_account"):
            key=self.keys[name]; original=self.node.values[key]; self.node.values[key]="0x01"
            with self.subTest(name=name), self.assertRaises(ValueError): p._snapshot(self.verified,self.node)
            self.node.values[key]=original
        self.node.nonce=5
        with self.assertRaises(ValueError): p._snapshot(self.verified,self.node)
        self.node.nonce=4; self.node.changed=True
        with self.assertRaises(ValueError): p._snapshot(self.verified,self.node)

    def test_explicit_prefix_and_nonce_are_not_only_hash_comparisons(self):
        for name in ("inbox_prefix_3","alith_account","vault_account","runtime","vault_code"):
            key=self.keys[name]; raw=self.node.values[key]; new="0x"+"00"*len(bytes.fromhex(raw[2:]))
            self.node.values[key]=new
            forged=copy.deepcopy(self.verified)
            forged["post_snapshot"]["value_sha256"][name]=hashlib.sha256(bytes.fromhex(new[2:])).hexdigest()
            with self.subTest(name=name), self.assertRaises(ValueError): p._snapshot(forged,self.node)
            self.node.values[key]=raw

    def test_public_capture_always_verifies_bundle_and_rejects_json(self):
        with patch.object(p.retrospective,"verify",side_effect=ValueError("not verified")) as verify, \
             patch.object(p.native,"load_pinned_runner") as load:
            with self.assertRaises(ValueError): p.capture(Path("/fake"))
            verify.assert_called_once(); load.assert_not_called()
        with patch.object(p.retrospective,"verify") as verify:
            with self.assertRaises(ValueError): p.capture({"post_snapshot":self.verified})
            verify.assert_not_called()

if __name__ == "__main__": unittest.main()
