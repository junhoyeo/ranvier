# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pure address/key derivation controls; not a chain or proof test."""
import unittest
import private_settlement as p

class PrivateSettlementTest(unittest.TestCase):
    def test_alias_key_matches_independently_qualified_vector(self):
        self.assertEqual(p.alias_key("0x"+"01"*20),
            "0x20d87d155b8660279cd539f3787891707f2c3d8844cf5f8061dabe50000f60e2e392a4a5e34b5797e64d765d73e9f903"+"01"*20)
        with self.assertRaises(ValueError): p.alias_key("0x01")
    def test_deposit_input_matches_native_witness_vector(self):
        fixture = p.run.ROOT.parents[1] / "fixtures/chain184-prepared-issuance/deposit-input.bcs"
        data = fixture.read_bytes()
        self.assertEqual(len(data), 329)
        offset = 185
        records = []
        for _ in range(2):
            receiver, refund = data[offset:offset+32], data[offset+32:offset+64]
            amount = int.from_bytes(data[offset+64:offset+72], "little")
            records.append((receiver, refund, amount)); offset += 72
        encoded, digest, total = p.deposit_input(records)
        self.assertEqual(encoded, data)
        self.assertEqual(digest, data[136:168])
        self.assertEqual(total, 1_000_100_000)
        with self.assertRaises(ValueError): p.deposit_input(records[:1])

    def test_create_and_legacy_mapping(self):
        # Alith nonce zero is the first deployed address observed in the private 498 verifier control.
        address = p.predicted_create(p.run.ALITH.address, 0)
        self.assertEqual(address.lower(), "0xc01ee7f10ea4af4673cfff62710e1d7792aba8f3")
        self.assertEqual(p.legacy_account(address).hex(), "c075a6a1dcae43c88cd3b7ed4eeedddeea6a54530d396e20f7ea9f61c03acfe3")
        self.assertNotEqual(address, p.predicted_create(p.run.ALITH.address, 1))

if __name__ == "__main__":
    unittest.main()
