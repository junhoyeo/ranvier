# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Portable regression tests for #326 receipt intent reconstruction."""
import copy
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from eth_account import Account
from eth_utils import keccak

sys.path.insert(0, str(Path(__file__).parent))
import verify_finalized_receipts as subject


VAULT = "0x" + "11" * 20
DA = "0x" + "44" * 32
POST = "0x" + "55" * 32
CHILD = b"child-public-values"
AGGREGATE = b"aggregate-public-values"
SUCCESSOR = "0x" + hashlib.sha256(CHILD).hexdigest()


def child():
    return {"height": 1, "predecessor": "0x" + "00" * 32, "daCommitment": DA,
            "postRoot": POST, "postVersion": 1}


def aggregate():
    return {"childCount": 1, "successor": SUCCESSOR, "firstHeight": 1, "lastHeight": 1}


class FinalizedReceiptTests(unittest.TestCase):
    def submission_fixture(self, root):
        aggregate_dir, child_dir = root / "aggregate", root / "child"
        aggregate_dir.mkdir(); child_dir.mkdir()
        (aggregate_dir / "public-values.bin").write_bytes(AGGREGATE)
        (aggregate_dir / "solidity-proof.bin").write_bytes(b"proof")
        (child_dir / "public-values.bin").write_bytes(CHILD)
        (child_dir / "envelope.bcs").write_bytes(b"envelope")
        return {"vault": VAULT}, aggregate_dir, child_dir

    def expected_submission(self, deployment, aggregate_dir, child_dir):
        with patch.object(subject, "decode_aggregate", return_value=aggregate()), \
             patch.object(subject, "decode_transition", return_value=child()), \
             patch.object(subject, "artifact", return_value=Path("artifact.json")), \
             patch.object(subject, "load_artifact", return_value={}), \
             patch.object(subject, "call_data", return_value=b"canonical-call"):
            return subject.expected_submit(deployment, aggregate_dir, subject.child_files([child_dir]))

    def test_submit_events_use_indexed_head_and_canonical_order(self):
        with tempfile.TemporaryDirectory() as directory:
            actual = self.expected_submission(*self.submission_fixture(Path(directory)))["expected_logs"]
        aggregate_hash = hashlib.sha256(AGGREGATE).hexdigest()
        expected = [
            {"address": VAULT, "topics": ["0x" + keccak(text="HeadAccepted(uint64,bytes32,bytes32)").hex(), subject.word(1), SUCCESSOR], "data": DA},
            {"address": VAULT, "topics": ["0x" + keccak(text="Initialized(uint64,bytes32,bytes32,uint64)").hex(), subject.word(1), SUCCESSOR], "data": "0x" + subject.raw(POST).hex() + (1).to_bytes(32, "big").hex()},
            {"address": VAULT, "topics": ["0x" + keccak(text="AggregateAccepted(uint64,uint64,bytes32,uint64,bytes32)").hex(), subject.word(1), subject.word(1), SUCCESSOR], "data": "0x" + (1).to_bytes(32, "big").hex() + aggregate_hash},
        ]
        self.assertEqual(actual, expected)

    def test_rejects_tampered_metadata_and_signed_transaction(self):
        with tempfile.TemporaryDirectory() as directory:
            deployment, aggregate_dir, child_dir = self.submission_fixture(Path(directory))
            expected = self.expected_submission(deployment, aggregate_dir, child_dir)
            meta = {"kind": "bind", "expected": expected}
            with patch.object(subject, "decode_aggregate", return_value=aggregate()), \
                 patch.object(subject, "decode_transition", return_value=child()), \
                 patch.object(subject, "artifact", return_value=Path("artifact.json")), \
                 patch.object(subject, "load_artifact", return_value={}), \
                 patch.object(subject, "call_data", return_value=b"canonical-call"):
                self.assertEqual(subject.reconstructed_expected(meta, deployment), expected)
                tampered = copy.deepcopy(meta)
                tampered["expected"]["expected_logs"][0]["topics"][2] = "0x" + "00" * 32
                with self.assertRaisesRegex(ValueError, "recorded expected intent"):
                    subject.reconstructed_expected(tampered, deployment)

            receipt = Path(directory) / "receipt.json"
            signed = Account.sign_transaction({"nonce": 0, "gasPrice": 20_000_000_000, "gas": 21_000, "to": VAULT, "value": 0, "data": expected["calldata"], "chainId": 42}, "0x5fb92d6e98884f76de468fa3f6278f8807c48bebc13595d45af5bdc4da702133")
            tx_hash = "0x" + signed.hash.hex()
            journal = {"transaction": tx_hash, "input_sha256": hashlib.sha256(subject.raw(expected["calldata"])).hexdigest(), "signed_raw": "0x" + bytes(signed.raw_transaction).hex()}
            receipt.with_suffix(".submitted.json").write_text(json.dumps(journal))
            tx = {"hash": tx_hash, "to": VAULT, "input": expected["calldata"], "value": "0x0"}
            self.assertEqual(subject.submitted_intent(receipt, tx, expected, VAULT)["transaction"], tx_hash)
            wrong = dict(tx); wrong["input"] = "0x"
            with self.assertRaisesRegex(ValueError, "RPC transaction differs"):
                subject.submitted_intent(receipt, wrong, expected, VAULT)


if __name__ == "__main__":
    unittest.main()
