# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic state-unit tests only; no finality, receipt or trie proof fixture."""
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import retrospective_deposit_bundle as bundle

class BundleUnitTest(unittest.TestCase):
    def test_post_snapshot_hashes_only_verified_in_memory_values(self):
        keys = {"absent":"key1", "present":"key2"}
        values = {"absent":None, "present":b"original"}
        ancestor = {"block_hash":"block", "state_root":"root", "block_number":123}
        with patch.object(Path,"read_bytes",side_effect=AssertionError("unexpected proof reread")):
            snapshot = bundle._post_snapshot(keys,values,ancestor,"block")
        self.assertEqual(snapshot["value_sha256"],
            {"absent":None, "present":hashlib.sha256(b"original").hexdigest()})
        values["present"] = b"changed"
        self.assertEqual(snapshot["value_sha256"]["present"],hashlib.sha256(b"original").hexdigest())
        with self.assertRaises(ValueError): bundle._post_snapshot(keys,{"absent":None},ancestor,"block")
        with self.assertRaises(ValueError): bundle._post_snapshot(keys,values,ancestor,"other")

    def test_missing_bundle_fails(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(FileNotFoundError):
            bundle.verify(Path(tmp))

    def test_event_words_bind_all_fields(self):
        event = bundle._expected_event(1, bytes.fromhex("ab"*32))
        self.assertEqual(event["address"], bundle.outcome.INBOX.lower())
        self.assertEqual(event["topics"][1], "0x"+ (1).to_bytes(32,"big").hex())
        self.assertEqual(event["topics"][2], "0x"+bundle.core.SPONSOR.hex())
        self.assertEqual(event["topics"][3], "0x"+bundle.outcome.ALITH_ACCOUNT.hex())
        self.assertEqual(event["data"], "0x"+(1_000_000_000).to_bytes(32,"big").hex()+"ab"*32)

    def test_journal_log_matches_authenticated_event(self):
        import copy
        expected=bundle._expected_event(0,bytes.fromhex("ab"*32))
        tx="0x"+"12"*32; block="0x"+"34"*32
        log=dict(expected, transactionHash=tx, blockHash=block, blockNumber="0x64",
            transactionIndex="0x0", logIndex="0x0", removed=False)
        receipt={"blockHash":block,"blockNumber":"0x64","transactionIndex":"0x0","logs":[log]}
        bundle._check_journal_log(receipt,[expected],tx)
        for key,value in (("address","0x"+"55"*20),("topics",[]),("data","0x"),
                ("removed",True),("transactionHash","0x"+"00"*32),
                ("blockHash","0x"+"00"*32),("blockNumber","0x65"),("transactionIndex","0x1")):
            altered=copy.deepcopy(receipt); altered["logs"][0][key]=value
            with self.subTest(field=key), self.assertRaises(Exception):
                bundle._check_journal_log(altered,[expected],tx)
        for logs in ([],[log,log]):
            altered=dict(receipt,logs=logs)
            with self.assertRaises(ValueError): bundle._check_journal_log(altered,[expected],tx)

    def test_parent_and_account_history(self):
        import copy
        c=bundle.core
        alith=bytes.fromhex("0200000000000000010000000000000048828da7d10100000000000000000000000000000000000000000000000000000000000000000080")
        vault=bytes.fromhex("02000000000000000100000001000000f4010000000000000000000000000000000000000000000000000000000000000000000000000080")
        values=[{"alith_account":alith,"vault_account":vault}]
        parent={"alith_account":c.decode_account_info_v498(alith),"vault_account":c.decode_account_info_v498(vault)}
        first=copy.deepcopy(parent); post=copy.deepcopy(parent)
        first["vault_account"]["free"] += 100_000
        post["vault_account"]["free"] += 1_000_100_000
        first["alith_account"]["nonce"] = 3
        post["alith_account"]["nonce"] = 4
        history=[parent,first,post]
        bundle._check_account_history(values,history)
        for stage,account,field in ((1,"alith_account","nonce"),(2,"vault_account","providers"),
                                     (1,"vault_account","free"),(2,"vault_account","free")):
            broken=copy.deepcopy(history); broken[stage][account][field] += 1
            with self.subTest(stage=stage,field=field), self.assertRaises(ValueError):
                bundle._check_account_history(values,broken)
        for account in ("alith_account","vault_account"):
            bad=[dict(values[0])]; bad[0][account] = bytes(56)
            with self.assertRaises(ValueError): bundle._check_account_history(bad,history)
        for heights in ([10,11,11,12],[10,11,20,21]): bundle._check_heights(heights)
        for heights in ([10,12,12,13],[10,11,20,22],[10,11,10,11]):
            with self.assertRaises(ValueError): bundle._check_heights(heights)
        bundle._check_intervening_state([{}, {"vault":1}, {"vault":1}, {}])
        with self.assertRaises(ValueError):
            bundle._check_intervening_state([{}, {"vault":1}, {"vault":2}, {}])
        self.assertEqual(bundle._check_start_nonce([{"nonce":2}]),2)
        for nonce in (0,3,True,2.0):
            with self.assertRaises(ValueError): bundle._check_start_nonce([{"nonce":nonce}])

    def test_synthetic_states_and_mutations(self):
        c=bundle.core; o=bundle.outcome
        # SCALE-encoded fake code: this tests state comparisons, not trie proof authentication.
        code=b"\x04a"; runtime=b"fake runtime"
        accounts=bytes(56)
        dep={"vault_runtime_sha256":hashlib.sha256(b"a").hexdigest(),
             "inbox_runtime_sha256":hashlib.sha256(b"a").hexdigest()}
        hashes={k:hashlib.sha256(code).hexdigest() for k in o.CODE_SHA256}
        heights=[100, 110]
        words=c.deposit_words([(c.OWNER,o.ALITH_ACCOUNT,100_000,heights[0]),
            (c.SPONSOR,o.ALITH_ACCOUNT,1_000_000_000,heights[1])])
        with patch.object(o,"CODE_SHA256",hashes), patch.object(c,"WASM_SHA256",hashlib.sha256(runtime).hexdigest()), \
             patch.object(c,"VERIFIER_HASH",c.keccak(b"a")):
            for count in range(3):
                values={key:None for key in bundle._keys()}
                values.update({"runtime":runtime,"vault_code":code,"inbox_code":code,"verifier_code":code,
                    "vault_account":accounts,"alith_account":accounts,"vault_slot_9":c.GENESIS,
                    "inbox_slot_0":c.evm_word(count+1)})
                for i in range(1,count+1):
                    for j,kind in enumerate(("digest","total","height")):
                        values[f"inbox_prefix_{3*i+j}"] = words[f"prefix_{i}_{kind}"]
                self.assertEqual(bundle._check_state(values,count,heights,dep)["vault_account"]["free"],0)
                for key in ("alith_alias","vault_alias","vault_slot_0","runtime","inbox_slot_0"):
                    bad=dict(values); bad[key]=b"bad"
                    with self.subTest(count=count,key=key), self.assertRaises(Exception):
                        bundle._check_state(bad,count,heights,dep)
                if count:
                    bad=dict(values); bad["inbox_prefix_3"]=bytes(32)
                    with self.assertRaises(Exception): bundle._check_state(bad,count,heights,dep)

if __name__ == "__main__": unittest.main()
