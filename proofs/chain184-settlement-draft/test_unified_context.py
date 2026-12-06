#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cross-check the independent Python codec against retained native Rust bytes."""
import hashlib
import unittest
from pathlib import Path
import encode
import decode_public
import unified_context as codec

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures/chain184-prepared-issuance"

class UnifiedContextTest(unittest.TestCase):
    def test_native_context_and_spec(self):
        zero = "00" * 32
        old = dict(deposits_count=0, deposits_digest=zero, deposits_cumulative=0,
            supply=0, issued_withdrawals=0, issued_deposit_refunds=0,
            fee_account_transferred=0, escrow_deposited=0, escrow_refunded=0)
        c = dict(vkey="07"*32, predecessor=zero, height=1, epoch=7, mode=0,
            pre_root=codec.GENESIS, pre_version=0, old=old)
        p = dict(chain_id=42, inbox="05"*20,
            ordered_inputs=hashlib.sha3_256((FIXTURE/"deposit-input.bcs").read_bytes()).hexdigest(),
            input_count=2, predecessor=zero, epoch=7, mode=0, visible_count=2,
            eligible_count=2, height=20, timestamp=0, cutoff=18)
        account = "08"*32
        self.assertEqual(codec.unified_context_bcs(c,p,account), (FIXTURE/"synthetic-context.bcs").read_bytes())
        public = (FIXTURE/"synthetic-public.bin").read_bytes()
        start = len(encode.PUBLIC) + 32 + len(encode.STATEMENT) + 3*32
        self.assertEqual(public[start:start+32], codec.execution_spec(account))
        self.assertNotEqual(codec.execution_spec(account), codec.execution_spec("09"*32))
        with self.assertRaises(ValueError): codec.execution_spec(zero)

    def test_public_decode_roundtrip_and_rejection(self):
        public = (FIXTURE/"synthetic-public.bin").read_bytes()
        decoded = decode_public.decode_public(public)
        self.assertEqual(decoded["statement"]["height"], 1)
        self.assertEqual(decoded["statement"]["new"]["deposits_count"], 2)
        self.assertEqual(decoded["statement"]["new"]["supply"], 1_000_100_000)
        self.assertEqual(encode.statement(decoded["statement"]), public[len(encode.PUBLIC)+32:])
        with self.assertRaises(ValueError): decode_public.decode_public(public[:-1])
        corrupt = bytearray(public); corrupt[0] ^= 1
        with self.assertRaises(ValueError): decode_public.decode_public(corrupt)

if __name__ == "__main__":
    unittest.main()
