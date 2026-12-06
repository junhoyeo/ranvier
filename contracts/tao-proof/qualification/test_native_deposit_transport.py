# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mock-only transport tests, with an unrelated test signer."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import native_deposit_transport as d

n = d.native


class FakeTransport:
    def __init__(self):
        self.sends = []
        self.fail = False
    def batch(self, calls):
        self.sends.append(calls)
        if self.fail:
            raise RuntimeError("indeterminate transport")
        return [{"result":"mock"}]


class FakeChecked:
    def __init__(self, evidence):
        self.evidence = evidence
        self.transport = FakeTransport()
        self.checked_calls = 0
        self.read_calls = []
    def checked(self):
        self.checked_calls += 1
        return self.transport
    def batch(self, calls):
        self.read_calls.append(calls)
        return [{"result":"read"}]


class DepositTransportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.signer = n.core.run.Account.from_key(bytes.fromhex("11"*32))
        signer_patch = patch.object(n.core.run, "ALITH", self.signer)
        signer_patch.start(); self.addCleanup(signer_patch.stop)
        evidence_patch = patch.object(n, "DEPOSIT_EVIDENCE", self.directory)
        evidence_patch.start(); self.addCleanup(evidence_patch.stop)
        self.checked = FakeChecked(self.directory)

    def make_intent(self, index=0, changes=None, signer=None):
        receiver, amount = ((n.core.OWNER, 100_000), (n.core.SPONSOR, 1_000_000_000))[index]
        payload = n.core.run.data("append(bytes32)", receiver)
        request = dict(chainId=42, nonce=2+index, gas=10_000_000, gasPrice=20_000_000_000,
            to=n.DEPOSIT_INBOX, data=payload, value=amount*n.core.WEI_PER_RAO)
        request.update(changes or {})
        raw = bytes((signer or self.signer).sign_transaction(request).raw_transaction)
        digest = "0x"+n.core.keccak(raw).hex()
        intent = {"signed_raw":"0x"+raw.hex(), "signed_tx_hash":digest, "chain_id":42,
            "sender":self.signer.address, "nonce":request["nonce"], "to":request.get("to"),
            "value":request["value"], "input_sha256":hashlib.sha256(bytes.fromhex(payload[2:])).hexdigest()}
        (self.directory / f"deposit-{index}-intent.json").write_text(json.dumps(intent))
        return intent["signed_raw"], n.DepositAuthorizationContext(2,index,digest)

    def test_reads_and_single_send_both_indices(self):
        for index in (0,1):
            raw, context = self.make_intent(index)
            node = d.ReviewedDepositNode(self.checked,context)
            self.assertEqual(node.rpc("eth_chainId"),"read")
            self.assertEqual(node.rpc("eth_sendRawTransaction",raw),"mock")
            with self.assertRaises(ValueError): node.rpc("eth_sendRawTransaction",raw)
            self.assertEqual(self.checked.checked_calls,2*(index+1))
            (self.directory / f"deposit-{index}-intent.json").unlink()
        self.assertEqual(len(self.checked.transport.sends),2)

    def test_mixed_and_multiple_sends_consume_authorization(self):
        for calls in ([('eth_sendRawTransaction',['0x00']), ('eth_chainId',[])],
                      [('eth_sendRawTransaction',['0x00']), ('eth_sendRawTransaction',['0x00'])]):
            raw, context = self.make_intent()
            node = d.ReviewedDepositNode(self.checked, context)
            with self.assertRaises(ValueError): node.batch(calls)
            with self.assertRaises(ValueError): node.rpc('eth_sendRawTransaction', raw)
            (self.directory / 'deposit-0-intent.json').unlink()
        self.assertEqual(self.checked.transport.sends,[])

    def test_wrong_signer_wrong_nonce_and_create_rejected(self):
        other = n.core.run.Account.from_key(bytes.fromhex('22'*32))
        cases = [({},other), ({'nonce':3},None), ({'to':None},None)]
        for changes, signer in cases:
            raw, context = self.make_intent(changes=changes,signer=signer)
            node = d.ReviewedDepositNode(self.checked,context)
            with self.assertRaises(Exception): node.rpc('eth_sendRawTransaction',raw)
            with self.assertRaises(ValueError): node.rpc('eth_sendRawTransaction',raw)
            (self.directory / 'deposit-0-intent.json').unlink()
        self.assertEqual(self.checked.transport.sends,[])

    def test_uncertain_transport_never_retried(self):
        raw, context = self.make_intent()
        self.checked.transport.fail = True
        node = d.ReviewedDepositNode(self.checked,context)
        with self.assertRaises(RuntimeError): node.rpc('eth_sendRawTransaction',raw)
        with self.assertRaises(ValueError): node.rpc('eth_sendRawTransaction',raw)
        self.assertEqual(len(self.checked.transport.sends),1)


if __name__ == '__main__': unittest.main()
