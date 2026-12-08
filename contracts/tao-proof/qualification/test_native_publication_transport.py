# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic signer and fake transport only. Never access a node."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import native_publication_transport as p

n = p.native

class FakeTransport:
    def __init__(self): self.calls=[]; self.fail=False
    def batch(self,calls):
        self.calls.append(calls)
        if self.fail: raise RuntimeError("uncertain")
        return [{"result":"fake"}]

class FakeChecked:
    def __init__(self,evidence): self.evidence=evidence; self.transport=FakeTransport(); self.checks=0
    def checked(self): self.checks+=1; return self.transport
    def batch(self,calls): return [{"result":"read"}]

class PublicationTransportTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.directory=Path(self.tmp.name)
        self.signer=n.core.run.Account.from_key(bytes.fromhex("11"*32))
        for x in (patch.object(n.core.run,"ALITH",self.signer), patch.object(n,"DEPOSIT_EVIDENCE",self.directory)):
            x.start(); self.addCleanup(x.stop)
        self.checked=FakeChecked(self.directory); self.ordered=p.EXPECTED_ORDERED_INPUTS

    def intent(self, changes=None, signer=None, ordered=None):
        payload=n.core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",ordered or self.ordered,2,bytes(32),7,0)
        request=dict(chainId=42,nonce=4,gas=10_000_000,gasPrice=20_000_000_000,
            to=n.DEPOSIT_INBOX,data=payload,value=0)
        request.update(changes or {})
        raw=bytes((signer or self.signer).sign_transaction(request).raw_transaction)
        digest="0x"+n.core.keccak(raw).hex()
        entry={"chain_id":request["chainId"], "sender":self.signer.address,"nonce":request["nonce"],
            "to":request.get("to"),"value":request["value"],
            "input_sha256":hashlib.sha256(bytes.fromhex(request["data"][2:])).hexdigest(),
            "signed_raw":"0x"+raw.hex(),"signed_tx_hash":digest}
        (self.directory/"publication-a-intent.json").write_text(json.dumps(entry))
        return entry["signed_raw"],p.PublicationContext(self.ordered,digest)

    def test_one_exact_send_and_checked_reads(self):
        raw,context=self.intent(); node=p.ReviewedPublicationNode(self.checked,context)
        self.assertEqual(node.rpc("eth_chainId"),"read")
        self.assertEqual(node.rpc("eth_sendRawTransaction",raw),"fake")
        self.assertEqual(self.checked.checks,2)
        with self.assertRaises(ValueError): node.rpc("eth_sendRawTransaction",raw)
        self.assertEqual(len(self.checked.transport.calls),1)

    def test_changed_fields_and_signer_are_rejected(self):
        other=n.core.run.Account.from_key(bytes.fromhex("33"*32))
        bad_data=n.core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",self.ordered,1,bytes(32),7,0)
        cases=[({"nonce":5},None),({"chainId":1},None),({"value":1},None),
            ({"to":"0x0000000000000000000000000000000000000001"},None),
            ({"to":None},None),({"gas":1},None),({"gasPrice":1},None),({"data":bad_data},None),({},other)]
        for change,signer in cases:
            raw,context=self.intent(change,signer)
            node=p.ReviewedPublicationNode(self.checked,context)
            with self.subTest(change=change), self.assertRaises(Exception): node.rpc("eth_sendRawTransaction",raw)
            with self.assertRaises(ValueError): node.rpc("eth_sendRawTransaction",raw)
        self.assertEqual(self.checked.transport.calls,[])

    def test_wrong_ordered_digest_and_hash_fail(self):
        raw,context=self.intent()
        for wrong in (p.PublicationContext(bytes.fromhex("44"*32),context.expected_hash),
                      p.PublicationContext(self.ordered,"0x"+"00"*32)):
            with self.assertRaises(ValueError): p.verify_raw(raw,self.directory,wrong)

    def test_other_nonzero_digest_rejected_even_when_journal_and_context_agree(self):
        wrong=bytes.fromhex("22"*32)
        raw,context=self.intent(ordered=wrong)
        with self.assertRaises(ValueError):
            p.verify_raw(raw,self.directory,p.PublicationContext(wrong,context.expected_hash))

    def test_mixed_multiple_and_uncertain_are_one_shot(self):
        raw,context=self.intent()
        for calls in ([('eth_sendRawTransaction',[raw]),('eth_chainId',[])],
                      [('eth_sendRawTransaction',[raw]),('eth_sendRawTransaction',[raw])]):
            node=p.ReviewedPublicationNode(self.checked,context)
            with self.assertRaises(ValueError): node.batch(calls)
            with self.assertRaises(ValueError): node.rpc('eth_sendRawTransaction',raw)
        self.checked.transport.fail=True
        node=p.ReviewedPublicationNode(self.checked,context)
        with self.assertRaises(RuntimeError): node.rpc('eth_sendRawTransaction',raw)
        with self.assertRaises(ValueError): node.rpc('eth_sendRawTransaction',raw)
        self.assertEqual(len(self.checked.transport.calls),1)

if __name__ == "__main__": unittest.main()
