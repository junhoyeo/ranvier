# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline reconciliation tests; no signing, node access or sending."""
import copy
import hashlib
import tempfile
import unittest
from pathlib import Path

import native_deposit_run as d


class NativeDepositRunTest(unittest.TestCase):
    def fixture(self, index):
        receiver, amount = ((d.core.OWNER, 100_000), (d.core.SPONSOR, 1_000_000_000))[index]
        refund = bytes.fromhex("a02a00e549cb104f710d3fe6f2f83e91524d2a40c4ed831658a120883077f9a9")
        first = hashlib.sha256(b"ranvier/tao-deposit/v1\0" + d.core.INSTANCE + bytes(32)
            + bytes(8) + d.core.OWNER + refund + (100_000).to_bytes(8,"big")).digest()
        prior = bytes(32) if index == 0 else first
        prior_total = 0 if index == 0 else 100_000
        digest = hashlib.sha256(b"ranvier/tao-deposit/v1\0" + d.core.INSTANCE + prior
            + index.to_bytes(8,"big") + receiver + refund + amount.to_bytes(8,"big")).digest()
        txhash, blockhash, parenthash = ("0x" + x * 64 for x in ("1", "2", "3"))
        sender = d.core.run.ALITH.address
        block = {"hash":blockhash, "number":"0x10", "parentHash":parenthash, "transactions":[txhash]}
        parent = {"hash":parenthash, "number":"0xf"}
        tx = {"hash":txhash, "blockHash":blockhash, "blockNumber":"0x10", "transactionIndex":"0x0",
            "nonce":hex(2+index), "chainId":"0x2a", "from":sender, "to":d.native.DEPOSIT_INBOX,
            "value":hex(amount*d.core.WEI_PER_RAO), "input":d.core.run.data("append(bytes32)", receiver)}
        log = {"address":d.native.DEPOSIT_INBOX, "topics":[d.EVENT, "0x"+index.to_bytes(32,"big").hex(),
            "0x"+receiver.hex(), "0x"+refund.hex()], "data":"0x"+(amount.to_bytes(32,"big")+digest).hex(),
            "removed":False, "transactionHash":txhash, "blockHash":blockhash, "blockNumber":"0x10",
            "transactionIndex":"0x0"}
        receipt = {"transactionHash":txhash,"status":"0x1","blockHash":blockhash,"blockNumber":"0x10",
            "transactionIndex":"0x0","from":sender,"to":d.native.DEPOSIT_INBOX,"logs":[log]}
        return dict(index=index, result={"hash":txhash,"receipt":receipt,"transaction":tx}, block=block,
            parent=parent, expected_nonce=2+index, expected_hash=txhash, observed_refund=refund, prior_digest=prior,
            prior_total=prior_total, count=index+1, prefix=(digest,prior_total+amount), prefix_height=16,
            before_balance=500, after_balance=500+amount)

    def test_both_provisional_receipts(self):
        for index in (0,1):
            fixture = self.fixture(index)
            self.assertEqual(d.reconcile(**fixture), fixture["prefix"])

    def test_rejects_wrong_event_block_and_state(self):
        fixture = self.fixture(0)
        def change_event(f): f["result"]["receipt"]["logs"][0]["topics"][2] = "0x"+"00"*32
        def change_refund(f): f["observed_refund"] = bytes.fromhex("56"*32)
        def change_amount(f): f["result"]["receipt"]["logs"][0]["data"] = "0x"+"00"*64
        def change_digest(f): f["prefix"] = (bytes(32), 100_000)
        def change_parent(f): f["parent"]["hash"] = "0x"+"ff"*32
        def change_block(f): f["result"]["receipt"]["blockHash"] = "0x"+"ff"*32
        def change_count(f): f["count"] = 2
        def change_balance(f): f["after_balance"] += 1
        def change_prefix_height(f): f["prefix_height"] += 1
        def change_nonce(f): f["result"]["transaction"]["nonce"] = "0x3"
        def change_index(f): f["result"]["transaction"]["transactionIndex"] = "0x1"
        def extra_transaction(f): f["block"]["transactions"].append("0x"+"44"*32)
        def extra_event(f): f["result"]["receipt"]["logs"].append(copy.deepcopy(f["result"]["receipt"]["logs"][0]))
        def unrelated_event(f):
            log = copy.deepcopy(f["result"]["receipt"]["logs"][0])
            log["address"] = "0x"+"ff"*20
            f["result"]["receipt"]["logs"].append(log)
        def bad_hash(f): f["expected_hash"] = "0x"+"ff"*32
        for mutate in (change_event, change_refund, change_amount, change_digest, change_parent,
                       change_block, change_count, change_balance, change_prefix_height, change_nonce,
                       change_index, extra_transaction,
                       extra_event, unrelated_event, bad_hash):
            bad = copy.deepcopy(fixture); mutate(bad)
            with self.subTest(mutate=mutate.__name__), self.assertRaises(ValueError): d.reconcile(**bad)

    def test_second_deposit_rejects_bad_prior_digest(self):
        fixture = self.fixture(1)
        fixture["prior_digest"] = bytes.fromhex("12"*32)
        with self.assertRaises(ValueError): d.reconcile(**fixture)

    def test_existing_outputs_never_reentered(self):
        names = [f"deposit-{i}-{kind}.json" for i in (0,1) for kind in ("intent","tx")]
        names += ["deposits.json", "issuance-input.bcs", "deposit-0-proof.json", "deposit-1-prefix-proof.json"]
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            d.reject_existing_outputs(directory)
            for name in names:
                path = directory / name
                path.touch()
                with self.assertRaises(ValueError): d.reject_existing_outputs(directory)
                path.unlink()


if __name__ == "__main__": unittest.main()
