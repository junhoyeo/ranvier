# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline header mapping tests, including fixed finalized #512 header."""
import copy
import hashlib
import unittest
from unittest.mock import patch
import native_frontier_mapping as m

HEADER = {'digest': {'logs': ['0x0661757261209c6dec0800000000', '0x0466726f6e880161995b16a07d76ce8da2433a6054109977344af327c1159b41ef18dd183903d500', '0x05617572610101c0368e5e315559a56855408944265a4653f33358986b9c5c886c64e6245ff510dc792fb23ad7e06e8ab85fa5f0eeebcec788990df7c38e00bf7e43645677b88e']}, 'extrinsicsRoot': '0xc62e7c223e598f244cb85005107f765df5b634e32d2ff6620f4df750848dd197', 'number': '0x200', 'parentHash': '0x0a99d7cf7673207c985713e980089ed1e74d2b932ea1a08cacecd3f1bb32683d', 'stateRoot': '0x039739bd460e41e3c0a4a871676f5037f2e5ff3543cc15d617eb8a1d95512669'}
SUBSTRATE = "0x95d0cc66da6e11469ecdf8eb29de39bd980c8dc0cf76585db410570c64c88427"
ETHEREUM = "0x61995b16a07d76ce8da2433a6054109977344af327c1159b41ef18dd183903d5"

class FrontierMappingTest(unittest.TestCase):
    def test_512_pinned_finalized_header(self):
        result = m.map_header(HEADER, SUBSTRATE, ETHEREUM)
        self.assertEqual(result["number"], 512)
        self.assertEqual(result["transaction_hashes"], [])
        self.assertIn("provisional",result["scope"])

    def test_wrong_header_or_ethereum_hash(self):
        bad = copy.deepcopy(HEADER); bad["stateRoot"] = "0x"+"00"*32
        with self.assertRaises(ValueError): m.map_header(bad,SUBSTRATE,ETHEREUM)
        with self.assertRaises(ValueError): m.map_header(HEADER,SUBSTRATE,"0x"+"00"*32)

    def test_rejects_bad_logs_even_if_header_hash_matches(self):
        original = HEADER["digest"]["logs"][1]
        raw = bytes.fromhex(original[2:])
        mutations = [[], [original,original], [original, "0x08"], ["0x06"+raw[1:].hex()],
            [original+"00"], ["0x"+(raw[:5]+bytes([0x8c])+raw[6:]+b"\x00").hex()],
            ["0x"+(raw[:6]+bytes([2])+raw[7:]).hex()],
            ["0x"+(raw[:39]+b"\x04").hex()],
            ["0x04"+b"fron".hex()+"890001"+"00"*32+"00"]]
        for logs in mutations:
            bad = copy.deepcopy(HEADER); bad["digest"]["logs"] = logs
            substrate = "0x"+hashlib.blake2b(m._pinned_encoder()(bad),digest_size=32).hexdigest()
            with self.subTest(logs=logs), self.assertRaises(ValueError): m.map_header(bad,substrate,ETHEREUM)

    def test_transaction_vector_and_trailing_rejection(self):
        block = bytes.fromhex(ETHEREUM[2:]); tx = bytes.fromhex("aa"*32)
        payload = b"\x01"+block+b"\x04"+tx
        log = "0x"+(b"\x04fron"+((len(payload)<<2)|1).to_bytes(2,"little")+payload).hex()
        value, txs = m._frontier_hashes([log])
        self.assertEqual((value,txs),(block,[tx]))
        with self.assertRaises(ValueError): m._frontier_hashes([log+"00"])

    def test_encoder_source_pin_enforced(self):
        with patch.dict(m.native.RUNNER_SHA256, {"capture_grandpa":"00"*32}):
            with self.assertRaises(ValueError): m.map_header(HEADER,SUBSTRATE,ETHEREUM)

if __name__ == "__main__": unittest.main()
