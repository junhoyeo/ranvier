# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
import unittest
import native_submission_b_evidence as b
import private_settlement as core

class TestBReceiptHelpers(unittest.TestCase):
    def test_claim_storage_slots(self):
        keys=b.claim_keys()
        self.assertEqual(keys["position"],core.evm_storage_key(b.outcome.VAULT,int("9af1da263322da0ea33b4c1da69fd478ede0de0bb99d3fe2c5ce0ad8fa34f689",16)))
        self.assertEqual(keys["intent"],core.evm_storage_key(b.outcome.VAULT,int("770bdd836b17ce88a7534893dbd8ffbca77513d5efeafdd9164aaf94ab41c76f",16)))
        self.assertEqual(keys["recipient_account"],core.system_account_key(bytes([1])*32))

    def test_boundary_packing(self):
        boundary={"deposits_count":2,"deposits_digest":"ab"*32,"deposits_cumulative":100,
            "supply":60,"issued_withdrawals":40,"issued_deposit_refunds":0,
            "fee_account_transferred":7,"escrow_deposited":0,"escrow_refunded":0}
        self.assertEqual(b.boundary_words(boundary),[core.evm_word(2),bytes.fromhex("ab"*32),
            core.evm_word(100 | (60<<128)),core.evm_word(40),core.evm_word(7),None])

    def test_original_leaf_digest_and_mutation(self):
        import hashlib
        leaf=b.LEAF
        raw=(b"ranvier/tao-obligation/leaf/v1\0"+core.byte32(leaf["instance"])
            +leaf["epoch"].to_bytes(8,"big")+leaf["height"].to_bytes(8,"big")
            +leaf["index"].to_bytes(8,"big")+core.byte32(leaf["intent"])
            +leaf["kind"].to_bytes(1,"big")+leaf["amount"].to_bytes(8,"big")
            +core.byte32(leaf["beneficiary"]))
        self.assertEqual(hashlib.sha256(raw).hexdigest(),b.OUTBOX)
        altered=bytearray(raw); altered[-1] ^= 1
        self.assertNotEqual(hashlib.sha256(altered).hexdigest(),b.OUTBOX)

    def test_original_request_intent(self):
        import hashlib
        request=hashlib.sha256(b"ranvier/tao-withdrawal/request/v1\0"+core.OWNER
            +(0).to_bytes(8,"big")+(40000).to_bytes(8,"big")+b.RECIPIENT).digest()
        self.assertEqual(hashlib.sha256(b"ranvier/tao-intent/withdrawal/v1\0"+core.INSTANCE+request).hexdigest(),b.INTENT)

    def test_assembler_requires_actual_capture(self):
        import native_submission_b_assemble as assemble
        self.assertEqual(assemble.entry_name("parent",3592),"parent3592")
        self.assertEqual(assemble.entry_name("post",3592),"block3592")
        with self.assertRaises(FileNotFoundError):
            assemble.assemble("/nonexistent-capture", "/nonexistent-evidence", "/nonexistent-stage",
                "/nonexistent-raw", "/nonexistent-boundary", "/nonexistent-claims", "/nonexistent-proof", 2)

    def test_missing_bundle_rejected(self):
        with self.assertRaises(FileNotFoundError):
            b.verify("/nonexistent-b-bundle","/nonexistent-publication","/nonexistent-a", "/nonexistent-pa", "/nonexistent-deposits")

if __name__ == "__main__": unittest.main()
