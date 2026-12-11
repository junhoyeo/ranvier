# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline recovery tests. The signer and transport are strictly synthetic."""
import json
import types
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import native_deposit_execute as e

real_check_first_live = e._check_first_live


class FakeChain:
    def __init__(self):
        self.sends = []
        self.nonce = 2
        self.transactions = {}
        self.receipts = {}
        self.automine = True
    def batch(self, calls):
        raw = calls[0][1][0]
        digest = "0x"+e.core.keccak(bytes.fromhex(raw[2:])).hex()
        self.sends.append(digest)
        if self.automine:
            self.nonce += 1
            self.transactions[digest] = {"hash":digest,"blockHash":"block"}
            self.receipts[digest] = {"transactionHash":digest,"blockHash":"block","status":"0x1"}
        return [{"result":digest}]

class FakeChecked:
    def __init__(self, chain, evidence): self.chain,self.evidence = chain,evidence
    def checked(self): return self.chain
    def batch(self,calls): return [{"result":self.rpc(method,*args)} for method,args in calls]
    def rpc(self, method, *args):
        if method == "eth_getTransactionCount": return hex(self.chain.nonce)
        if method == "eth_getTransactionByHash": return self.chain.transactions.get(args[0])
        if method == "eth_getTransactionReceipt": return self.chain.receipts.get(args[0])
        raise AssertionError(method)

class ExecuteTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.run = Path(self.tmp.name); self.evidence = self.run/"evidence"; self.evidence.mkdir()
        self.chain = FakeChain()
        self.signer = e.core.run.Account.from_key(bytes.fromhex("11"*32))
        times = iter(range(0, 10_000, 181))
        fake_time = types.SimpleNamespace(monotonic=lambda:next(times), sleep=lambda _:None)
        patches = [patch.object(e,"RUN",self.run), patch.object(e,"EVIDENCE",self.evidence),
            patch.object(e.native,"RUN_DIR",self.run), patch.object(e.native,"DEPOSIT_EVIDENCE",self.evidence),
            patch.object(e.core.run,"ALITH",self.signer),
            patch.object(e.native,"CheckedNode",side_effect=lambda *a: FakeChecked(self.chain,self.evidence)),
            patch.object(e.receipt,"run",side_effect=lambda capture, output: output.mkdir()),
            patch.object(e.outcome,"verify",return_value={"block":e.outcome.BLOCK,"state_root":e.outcome.ROOT}),
            patch.object(e.provisional,"_snapshot",return_value={"base_nonce":2}),
            patch.object(e,"_check_first_live"), patch.object(e,"time",fake_time),
            patch.dict(e.sys.modules,{"native_chain":object(),"live_chain":object()})]
        for item in patches: item.start(); self.addCleanup(item.stop)

    def observation(self,node,index,result,nonce,digest,prior,total):
        self.assertTrue((self.evidence/f"deposit-{index}-tx.json").exists())
        if index == 1: self.assertTrue((self.evidence/"deposit-0-observation.json").exists())
        return {"prefix_digest":"0x"+(bytes([index+1])*32).hex(),"prefix_total":total+1,
            "ethereum_block":{"number":hex(20+index)}}

    def test_two_sends_and_idempotent_read_only_reentry(self):
        with patch.object(e,"_observation",side_effect=self.observation):
            self.assertIn("provisional",e.execute()["scope"])
            self.assertEqual(len(self.chain.sends),2)
            e.execute()
            self.assertEqual(len(self.chain.sends),2)

    def test_unknown_then_recover_without_resend(self):
        self.chain.automine = False
        with patch.object(e,"_observation",side_effect=self.observation):
            with self.assertRaises(ValueError): e.execute()
            self.assertEqual(len(self.chain.sends),1)
            with self.assertRaises(ValueError): e.execute()
            self.assertEqual(len(self.chain.sends),1)
            digest = self.chain.sends[0]
            self.chain.transactions[digest] = {"hash":digest,"blockHash":"block"}
            self.chain.receipts[digest] = {"transactionHash":digest,"blockHash":"block","status":"0x1"}
            self.chain.nonce = 3; self.chain.automine = True
            e.execute()
            self.assertEqual(len(self.chain.sends),2)
            self.assertNotEqual(self.chain.sends[0],self.chain.sends[1])

    def test_failed_observation_then_recovery(self):
        with patch.object(e,"_observation",side_effect=ValueError("bad event")):
            with self.assertRaises(ValueError): e.execute()
        self.assertEqual(len(self.chain.sends),1)
        self.assertTrue((self.evidence/"deposit-0-tx.json").exists())
        self.assertFalse((self.evidence/"deposit-1-intent.json").exists())
        with patch.object(e,"_observation",side_effect=self.observation): e.execute()
        self.assertEqual(len(self.chain.sends),2)

    def test_conflicting_stored_result_halts_without_new_sign_or_send(self):
        with patch.object(e,"_observation",side_effect=ValueError("stop")):
            with self.assertRaises(ValueError): e.execute()
        path = self.evidence/"deposit-0-tx.json"; path.write_text("{}")
        with patch.object(e,"_observation",side_effect=self.observation):
            with self.assertRaises(ValueError): e.execute()
        self.assertEqual(len(self.chain.sends),1)
        self.assertFalse((self.evidence/"deposit-1-intent.json").exists())

    def test_fresh_reverted_receipt_is_durable_before_halt_and_recovery(self):
        send = FakeChain.batch
        def reverted_batch(chain, calls):
            rows = send(chain,calls)
            chain.receipts[chain.sends[-1]]["status"] = "0x0"
            return rows
        with patch.object(FakeChain,"batch",reverted_batch):
            for stage in ("new-send", "fixed-hash-recovery"):
                with self.subTest(stage=stage), self.assertRaisesRegex(ValueError,"transaction reverted"):
                    e.execute()
                self.assertEqual(len(self.chain.sends),1)
                result = json.loads((self.evidence/"deposit-0-tx.json").read_bytes())
                self.assertEqual(result["hash"],self.chain.sends[0])
                self.assertEqual(result["receipt"]["status"],"0x0")
                self.assertEqual(result["transaction"],self.chain.transactions[self.chain.sends[0]])
                self.assertFalse((self.evidence/"deposit-0-observation.json").exists())
                self.assertFalse((self.evidence/"deposit-1-intent.json").exists())

    def test_later_mined_reverted_receipt_is_durable_on_recovery(self):
        self.chain.automine=False
        with self.assertRaises(ValueError): e.execute()
        digest=self.chain.sends[0]
        self.chain.transactions[digest] = {"hash":digest,"blockHash":"block"}
        self.chain.receipts[digest] = {"transactionHash":digest,"blockHash":"block","status":"0x0"}
        with self.assertRaisesRegex(ValueError,"transaction reverted"): e.execute()
        result = json.loads((self.evidence/"deposit-0-tx.json").read_bytes())
        self.assertEqual(result["transaction"],self.chain.transactions[digest])
        self.assertEqual(result["receipt"],self.chain.receipts[digest])
        self.assertEqual(len(self.chain.sends),1)
        self.assertFalse((self.evidence/"deposit-1-intent.json").exists())

    def test_pending_and_reverted_never_resume_or_resend(self):
        with patch.object(e,"_observation",side_effect=ValueError("stop")):
            with self.assertRaises(ValueError): e.execute()
        digest = self.chain.sends[0]
        for receipt in (None, {"transactionHash":digest,"blockHash":"block","status":"0x0"}):
            self.chain.receipts[digest] = receipt
            with self.assertRaises(ValueError): e.execute()
            self.assertEqual(len(self.chain.sends),1)

    def test_intent_written_but_transport_uncertain_never_rebroadcasts(self):
        with patch.object(FakeChain,"batch",side_effect=RuntimeError("lost response")):
            with self.assertRaises(RuntimeError): e.execute()
        self.assertTrue((self.evidence/"deposit-0-intent.json").exists())
        with self.assertRaises(ValueError): e.execute()
        self.assertEqual(self.chain.sends,[])
        self.assertFalse((self.evidence/"deposit-1-intent.json").exists())

    def test_new_send_pending_then_mined_waits_without_resend(self):
        self.chain.automine = False
        ticks = iter(range(100))
        def advance(_):
            digest = self.chain.sends[0]
            self.chain.transactions[digest] = {"hash":digest,"blockHash":"block"}
            self.chain.receipts[digest] = {"transactionHash":digest,"blockHash":"block","status":"0x1"}
            self.chain.nonce = 3
            self.chain.automine = True
        clock = types.SimpleNamespace(monotonic=lambda:next(ticks), sleep=advance)
        with patch.object(e,"time",clock), patch.object(e,"_observation",side_effect=self.observation):
            e.execute()
        self.assertEqual(len(self.chain.sends),2)
        self.assertNotEqual(self.chain.sends[0],self.chain.sends[1])

    def test_only_one_of_transaction_or_receipt_is_visible_halts(self):
        self.chain.automine=False
        with self.assertRaises(ValueError): e.execute()
        digest=self.chain.sends[0]
        cases = [({"hash":digest,"blockHash":"block"},None),
                 (None,{"transactionHash":digest,"blockHash":"block","status":"0x1"})]
        for tx,rcpt in cases:
            self.chain.transactions[digest]=tx; self.chain.receipts[digest]=rcpt
            with self.assertRaises(ValueError): e.execute()
            self.assertEqual(len(self.chain.sends),1)

    def test_same_inclusion_block_never_qualifies(self):
        def same_block(node,index,result,nonce,digest,prior,total):
            return {"prefix_digest":"0x"+(bytes([index+1])*32).hex(),"prefix_total":total+1,
                "ethereum_block":{"number":"0x14"}}
        with patch.object(e,"_observation",side_effect=same_block):
            with self.assertRaises(ValueError): e.execute()
        self.assertEqual(len(self.chain.sends),2)
        self.assertTrue((self.evidence/"deposit-1-tx.json").exists())
        self.assertFalse((self.evidence/"deposit-1-observation.json").exists())

    def test_incomplete_preflight_blocks_before_new_report(self):
        (self.evidence/"deposit-0-preflight.json").write_text("{}")
        with self.assertRaises(ValueError): e.execute()
        self.assertEqual(list(self.run.glob("deposit-create-receipts-*")),[])
        self.assertEqual(self.chain.sends,[])

    def test_orphan_proof_or_second_intent_rejected(self):
        for name in ("deposit-0-proof.json", "deposit-1-intent.json", "deposit-0-tx.json"):
            path = self.evidence/name; path.touch()
            with self.assertRaises(ValueError): e.execute()
            path.unlink()
        self.assertEqual(self.chain.sends,[])

    def test_bad_snapshot_and_live_first_state_halt(self):
        with patch.object(e.provisional,"_snapshot",return_value={"base_nonce":3}):
            with self.assertRaises(ValueError): e.execute()
        self.assertEqual(self.chain.sends,[])
        with patch.object(e,"_observation",side_effect=self.observation), \
             patch.object(e,"_check_first_live",side_effect=ValueError("stale")):
            with self.assertRaises(ValueError): e.execute()
        self.assertEqual(len(self.chain.sends),1)
        self.assertFalse((self.evidence/"deposit-1-intent.json").exists())

    def test_current_state_must_still_match_first_deposit(self):
        class Node:
            def __init__(self): self.nonce = 3; self.canonical = "substrate"
            def rpc(self, method, *args):
                if method == "eth_getBlockByNumber": return {"number":"0x20", "hash":"evm"}
                if method == "chain_getBlockHash": return self.canonical
                if method == "eth_getTransactionCount": return hex(self.nonce)
                raise AssertionError(method)
        node = Node()
        digest = bytes.fromhex("11"*32)
        state = {"count":1, "prefix":(digest,100_000), "height":16, "balance":100_500,
            "refund":e.outcome.ALITH_ACCOUNT}
        observation = {"prefix_digest":"0x"+digest.hex(), "prefix_total":100_000,
            "prefix_height":16, "vault_after":100_500}
        def call(node,address,sig,args,types,block):
            if sig == "count()": return (state["count"],)
            if sig == "prefix(uint64)": return state["prefix"]
            if sig == "prefixHeight(uint64)": return (state["height"],)
            raise AssertionError(sig)
        with patch.object(e,"_mapped_block",return_value=("substrate",{})), \
             patch.object(e.core,"call",side_effect=call), \
             patch.object(e.core,"mapped",side_effect=lambda *a:state["refund"]), \
             patch.object(e.core,"native_balance",side_effect=lambda *a:state["balance"]):
            real_check_first_live(node,observation)
            for key,bad in (("count",2), ("prefix",(bytes(32),100_000)), ("height",17),
                            ("balance",1), ("refund",bytes(32))):
                prior=state[key]; state[key]=bad
                with self.subTest(key=key), self.assertRaises(ValueError): real_check_first_live(node,observation)
                state[key]=prior
            node.nonce=4
            with self.assertRaises(ValueError): real_check_first_live(node,observation)
            node.nonce=3; node.canonical="reorg"
            with self.assertRaises(ValueError): real_check_first_live(node,observation)

    def test_preflight_tamper_stops_before_new_report(self):
        with patch.object(e,"_observation",side_effect=ValueError("stop")):
            with self.assertRaises(ValueError): e.execute()
        reports = len(list(self.run.glob("deposit-create-receipts-*")))
        preflight = self.evidence/"deposit-0-preflight.json"
        preflight.write_bytes(preflight.read_bytes()+b" ")
        with self.assertRaises(ValueError): e.execute()
        self.assertEqual(len(list(self.run.glob("deposit-create-receipts-*"))),reports)
        self.assertEqual(len(self.chain.sends),1)

    def test_observation_rejects_mismatched_parent_and_transaction_list(self):
        class Node:
            def rpc(self,method,*args):
                if method == "eth_getBlockByHash":
                    if args[0] == "evm-block": return {"number":"0x10", "hash":"evm-block", "parentHash":"evm-parent"}
                    return {"number":"0xf", "hash":"evm-parent"}
                raise AssertionError("state queried before mapping checks")
        result = {"hash":"0x"+"11"*32, "receipt":{"blockHash":"evm-block"}}
        for block_mapping in ({"substrate_parent":"wrong", "transaction_hashes":[result["hash"]]},
                              {"substrate_parent":"sub-parent", "transaction_hashes":[result["hash"],"extra"]}):
            with patch.object(e,"_mapped_block",side_effect=[("sub-block",block_mapping),("sub-parent",{})]):
                with self.assertRaises(ValueError): e._observation(Node(),0,result,2,result["hash"],bytes(32),0)

if __name__ == "__main__": unittest.main()
