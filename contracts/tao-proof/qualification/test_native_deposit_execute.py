# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Sender orchestration tests. No live node or real signer is used."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import native_deposit_execute as e


class FakeTransport:
    def __init__(self, parent): self.parent = parent
    def batch(self, calls):
        self.parent.sends.append(calls[0][1][0])
        self.parent.nonce += 1
        return [{"result":"mock"}]

class FakeChecked:
    def __init__(self, _native, _live, _run, evidence):
        self.evidence = evidence
        self.sends = []
        self.nonce = 2
        self.transport = FakeTransport(self)
    def checked(self): return self.transport
    def batch(self, calls): return [{"result":hex(self.nonce)} for _ in calls]
    def rpc(self, method, *args):
        if method == "eth_getTransactionCount": return hex(self.nonce)
        raise AssertionError(method)

class ExecuteTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.run = Path(self.tmp.name); self.evidence = self.run / "evidence"; self.evidence.mkdir()
        self.checked = None
        def checked(*args):
            self.checked = FakeChecked(*args)
            return self.checked
        signer = e.core.run.Account.from_key(bytes.fromhex("11"*32))
        patches = [patch.object(e,"RUN",self.run), patch.object(e,"EVIDENCE",self.evidence),
            patch.object(e,"CREATE_REPORT",self.run/"create-report"),
            patch.object(e.native,"RUN_DIR",self.run), patch.object(e.native,"DEPOSIT_EVIDENCE",self.evidence),
            patch.object(e.core.run,"ALITH",signer), patch.object(e.native,"CheckedNode",side_effect=checked),
            patch.object(e.receipt,"run",side_effect=lambda capture, output: output.mkdir()),
            patch.object(e.outcome,"verify",return_value={"block":e.outcome.BLOCK,"state_root":e.outcome.ROOT}),
            patch.object(e.provisional,"_snapshot",return_value={"base_nonce":2}),
            patch.dict(e.sys.modules,{"native_chain":object(),"live_chain":object()})]
        for item in patches:
            item.start(); self.addCleanup(item.stop)

    def tx(self,node,to,payload,value,nonce,journal):
        intent = json.loads(journal.read_text())
        node.rpc("eth_sendRawTransaction",intent["signed_raw"])
        return {"hash":intent["signed_tx_hash"]}

    def test_two_sends_only_after_first_reconciliation_and_persistence(self):
        def observation(node,index,result,nonce,digest,prior,total):
            self.assertEqual(json.loads((self.evidence/f"deposit-{index}-tx.json").read_text()), result)
            if index == 1: self.assertTrue((self.evidence/"deposit-0-observation.json").exists())
            return {"prefix_digest":"0x"+(bytes([index+1])*32).hex(),"prefix_total":total+1}
        with patch.object(e.core,"tx",side_effect=self.tx), patch.object(e,"_observation",side_effect=observation):
            result = e.execute()
            self.assertEqual(len(self.checked.sends),2)
            self.assertIn("provisional",result["scope"])
            self.assertTrue((self.evidence/"deposit-1-observation.json").exists())
            with self.assertRaises(ValueError): e.execute()
            self.assertEqual(len(self.checked.sends),2)

    def test_failed_first_observation_never_sends_second(self):
        with patch.object(e.core,"tx",side_effect=self.tx), patch.object(e,"_observation",side_effect=ValueError("bad event")):
            with self.assertRaises(ValueError): e.execute()
            self.assertEqual(len(self.checked.sends),1)
            self.assertTrue((self.evidence/"deposit-0-tx.json").exists())
            self.assertFalse((self.evidence/"deposit-1-intent.json").exists())
            with self.assertRaises(ValueError): e.execute()

    def test_observation_rejects_mismatched_substrate_parent_or_transaction_list(self):
        class Node:
            def rpc(self,method,*args):
                if method == "eth_getBlockByHash":
                    if args[0] == "evm-block": return {"number":"0x10", "hash":"evm-block", "parentHash":"evm-parent"}
                    return {"number":"0xf", "hash":"evm-parent"}
                raise AssertionError("state queried before mapping checks")
        result = {"hash":"0x"+"11"*32, "receipt":{"blockHash":"evm-block"}}
        for block_mapping in ({"substrate_parent":"wrong", "transaction_hashes":[result["hash"]]},
                              {"substrate_parent":"sub-parent", "transaction_hashes":[result["hash"],"extra"]}):
            with patch.object(e,"_mapped_block",side_effect=[("sub-block",block_mapping),
                    ("sub-parent",{})]):
                with self.assertRaises(ValueError):
                    e._observation(Node(),0,result,2,result["hash"],bytes(32),0)

    def test_orphan_output_blocks_before_receipt_and_signing(self):
        (self.evidence/"deposit-0-proof.json").touch()
        with self.assertRaises(ValueError): e.execute()
        self.assertFalse((self.run/"create-report").exists())
        self.assertIsNone(self.checked)

    def test_preflight_and_observation_artifacts_block_reentry(self):
        for name in ("deposit-0-preflight.json", "deposit-0-observation.json", "deposit-1-observation.json"):
            path = self.evidence/name
            path.touch()
            with self.assertRaises(ValueError): e.execute()
            path.unlink()
        self.assertFalse((self.run/"create-report").exists())

    def test_dangling_create_report_symlink_blocks_reentry(self):
        (self.run/"create-report").symlink_to(self.run/"missing")
        with self.assertRaises(ValueError): e.execute()
        self.assertIsNone(self.checked)

    def test_wrong_baseline_nonce_blocks_before_signing(self):
        with patch.object(e.provisional,"_snapshot",return_value={"base_nonce":3}):
            with self.assertRaises(ValueError): e.execute()
        self.assertEqual(self.checked.sends,[])
        self.assertFalse((self.evidence/"deposit-0-intent.json").exists())

if __name__ == "__main__": unittest.main()
