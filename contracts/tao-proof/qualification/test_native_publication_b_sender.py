# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic-key fake-node tests; never run real B transaction."""
import copy
import hashlib
import json
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch
import native_publication_b_sender as s
import native_submission_a_evidence as a_evidence

real_snapshot=s._snapshot

class Chain:
    def __init__(self): self.sent=[]; self.receipts={}; self.fail=False
    def batch(self,calls):
        raw=calls[0][1][0]; digest="0x"+s.core.keccak(bytes.fromhex(raw[2:])).hex(); self.sent.append(digest)
        if self.fail: raise RuntimeError("uncertain")
        self.receipts[digest]={"hash":digest,"transaction":{"hash":digest,"blockHash":"block"},
            "receipt":{"transactionHash":digest,"blockHash":"block","status":"0x1"}}
        return [{"result":digest}]
class Checked:
    def __init__(self,chain,evidence): self.chain=chain; self.evidence=evidence
    def checked(self): return self.chain
    def batch(self,calls): raise AssertionError(calls)

class BSenderTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.run=Path(self.tmp.name).resolve(); self.evidence=self.run/"evidence"; self.evidence.mkdir()
        witness=self.run/"private"; witness.mkdir(mode=0o700); self.input=witness/"transactions.bcs"
        self.input.write_bytes(b"x"*843); self.sha=hashlib.sha256(self.input.read_bytes()).hexdigest()
        self.ordered=hashlib.sha3_256(self.input.read_bytes()).digest(); self.chain=Chain()
        self.signer=s.core.run.Account.from_key(bytes.fromhex("11"*32))
        self.keys=s.deposits._keys(); values={name:None for name in self.keys}
        values.update({"vault_slot_0":s.core.evm_word(1),"vault_slot_1":s.b.A_HEAD,
            "vault_slot_9":s.b.A_ROOT,"vault_slot_10":s.core.evm_word(2)})
        signer=bytearray(56); signer[:4]=(6).to_bytes(4,"little")
        vault=bytearray(56); vault[16:24]=(1_000_100_500).to_bytes(8,"little")
        values["alith_account"]=bytes(signer); values["vault_account"]=bytes(vault)
        self.values=values
        boundary={"deposits_count":2,"deposits_digest":"c2e312bac85759202426d13beabfdaac042bec83fc9619b53c59c2a64c65e8ec",
            "deposits_cumulative":1_000_100_000,"supply":1_000_100_000,"issued_withdrawals":0,
            "issued_deposit_refunds":0,"fee_account_transferred":0,"escrow_deposited":0,"escrow_refunded":0}
        self.verified={"accepted_head":"0x"+s.b.A_HEAD.hex(),"accepted_root":"0x"+s.b.A_ROOT.hex(),
            "accepted_version":2,"accepted_boundary":boundary,"input_sha256":{"proof":"abc"},
            "post_snapshot":{"block_hash":"old","block_number":2414,
                "value_sha256":{k:None if v is None else hashlib.sha256(v).hexdigest() for k,v in values.items()}}}
        self.verifier=types.SimpleNamespace(verify=lambda *args:self.verified)
        patches=[patch.object(s,"RUN",self.run),patch.object(s,"EVIDENCE",self.evidence),
            patch.object(s.native,"RUN_DIR",self.run),patch.object(s.native,"DEPOSIT_EVIDENCE",self.evidence),
            patch.object(s.core.run,"ALITH",self.signer),patch.object(s.b,"B_TRANSACTIONS",self.input),
            patch.object(s.b,"APPROVED_B_SHA256",self.sha),patch.object(s.b,"APPROVED_B_ORDERED",self.ordered),
            patch.object(a_evidence,"verify",side_effect=lambda *args:self.verifier.verify(*args)),
            patch.object(s.native,"load_pinned_runner",return_value=(None,None)),
            patch.object(s.native,"CheckedNode",side_effect=lambda *a:Checked(self.chain,self.evidence)),
            patch.object(s,"_snapshot",return_value={"nonce":6,"ordered_inputs":"0x"+self.ordered.hex()}),
            patch.object(s.deposit,"_wait_new_receipt",side_effect=lambda node,digest:self.chain.receipts[digest]),
            patch.object(s.deposit,"_receipt_result",side_effect=lambda node,digest:self.chain.receipts[digest])]
        for obj in patches: obj.start(); self.addCleanup(obj.stop)
        self.keys=s.deposits._keys()
    def observed(self,node,result,digest,ordered):
        self.assertEqual(json.loads((self.evidence/"publication-b-tx.json").read_bytes()),result)
        return {"scope":"provisional", "publication_id":"synthetic"}
    def test_one_send_and_read_only_recovery(self):
        with patch.object(s.b,"observe",side_effect=self.observed):
            self.assertIn("provisional",s.execute(self.run/"bundle")["scope"])
            s.execute(self.run/"bundle")
        self.assertEqual(len(self.chain.sent),1)
    def test_verifier_failure_prevents_sign_and_node(self):
        self.verifier.verify=lambda *args:(_ for _ in ()).throw(ValueError("no finality"))
        with patch.object(s,"_new_intent") as sign,patch.object(s.native,"load_pinned_runner") as load:
            with self.assertRaisesRegex(ValueError,"no finality"): s.execute(self.run/"bundle")
            sign.assert_not_called(); load.assert_not_called()
        self.assertEqual(self.chain.sent,[])
    def test_unknown_existing_never_resends(self):
        self.chain.fail=True
        with self.assertRaises(RuntimeError): s.execute(self.run/"bundle")
        with self.assertRaises(KeyError): s.execute(self.run/"bundle")
        self.assertEqual(len(self.chain.sent),1)
    def test_reverted_durable_before_halt(self):
        send=Chain.batch
        def reverted(chain,calls):
            rows=send(chain,calls); chain.receipts[chain.sent[-1]]["receipt"]["status"]="0x0"; return rows
        with patch.object(Chain,"batch",reverted),patch.object(s.b,"observe") as observe:
            for _ in range(2):
                with self.assertRaisesRegex(ValueError,"reverted"): s.execute(self.run/"bundle")
                self.assertEqual(json.loads((self.evidence/"publication-b-tx.json").read_bytes())["receipt"]["status"],"0x0")
            observe.assert_not_called()
        self.assertEqual(len(self.chain.sent),1)
    def test_mismatch_or_untrusted_bundle_type_halts(self):
        self.verified["accepted_version"]=3
        with self.assertRaises(ValueError): s.execute(self.run/"bundle")
        with self.assertRaises(ValueError): s.execute({"scope":"forged"})
        self.assertEqual(self.chain.sent,[])
    def test_real_snapshot_enforces_post_state_nonce_and_expiry(self):
        raw={self.keys[k]:None if v is None else "0x"+v.hex() for k,v in self.values.items()}
        block="0x"+hashlib.blake2b(b"header",digest_size=32).hexdigest()
        class Node:
            def __init__(self): self.raw=raw; self.nonce=6; self.timestamp=s.b.EXPIRY-1; self.final=block; self.calls=[]
            def batch(self,calls):
                self.calls.append(calls); rows=[]
                for method,args in calls:
                    if method=="chain_getHeader": value={"number":hex(2500)}
                    elif method=="eth_getBlockByNumber": value={"number":hex(2500),"hash":"evm","timestamp":hex(self.timestamp)}
                    elif method=="chain_getBlockHash": value=s.core.L1_GENESIS if args else self.final
                    elif method=="eth_chainId": value="0x2a"
                    elif method=="state_getRuntimeVersion": value={"specVersion":498,"stateVersion":1,"transactionVersion":2,"other":"ok"}
                    elif method=="state_getStorage": value=self.raw[args[0]]
                    elif method=="eth_getTransactionCount": value=hex(self.nonce)
                    else: raise AssertionError(method)
                    rows.append({"jsonrpc":"2.0","id":len(rows),"result":value})
                return rows
        node=Node()
        with patch.object(s.mapping,"_pinned_encoder",return_value=lambda header:b"header"), \
             patch.object(s.mapping,"map_header",return_value={"number":2500}):
            got=real_snapshot(self.verified,node)
            self.assertEqual(got["nonce"],6); self.assertEqual(len(node.calls),2)
            key=self.keys["vault_slot_1"]; original=node.raw[key]; node.raw[key]="0x"+"00"*32
            with self.assertRaises(ValueError): real_snapshot(self.verified,node)
            node.raw[key]=original; node.nonce=7
            with self.assertRaises(ValueError): real_snapshot(self.verified,node)
            node.nonce=6; node.timestamp=s.b.EXPIRY
            with self.assertRaises(ValueError): real_snapshot(self.verified,node)
            node.timestamp=s.b.EXPIRY-1; node.final="reorg"
            with self.assertRaises(ValueError): real_snapshot(self.verified,node)

    def test_changed_input_and_conflicting_result_halt_without_resend(self):
        with patch.object(s.b,"observe",side_effect=ValueError("stop")):
            with self.assertRaises(ValueError): s.execute(self.run/"bundle")
        self.assertEqual(len(self.chain.sent),1)
        self.input.write_bytes(b"y"*843)
        with self.assertRaises(ValueError): s.execute(self.run/"bundle")
        self.assertEqual(len(self.chain.sent),1)
        self.input.write_bytes(b"x"*843)
        (self.evidence/"publication-b-tx.json").write_text("{}")
        with self.assertRaises(ValueError): s.execute(self.run/"bundle")
        self.assertEqual(len(self.chain.sent),1)

    def test_signer_lock_prevents_parallel_authorization(self):
        import fcntl
        with (self.run/"alith-signer.lock").open("a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError): s.execute(self.run/"bundle")
        self.assertEqual(self.chain.sent,[])

    def test_bad_preflight_or_orphan_halts(self):
        (self.evidence/"publication-b-observation.json").touch()
        with self.assertRaises(ValueError): s.execute(self.run/"bundle")
        self.assertEqual(self.chain.sent,[])

if __name__=="__main__": unittest.main()
