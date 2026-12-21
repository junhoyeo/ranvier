# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check the private-contract identity independently of local RPC readbacks."""

import importlib.util
import unittest

if importlib.util.find_spec("eth_abi") is None:
    raise unittest.SkipTest("Use the offline Autopilot Python environment")

import market_code


class ContractTemplates(unittest.TestCase):
    def test_all_immutable_copies_and_every_opcode_are_checked(self):
        issuer = bytes.fromhex("11" * 32)
        code = b"\x7f" + issuer + b"\x7f" + issuer + b"\x00"
        artifact = {
            "deployedBytecode": {"object": "0x7f" + "00" * 32 + "7f" + "00" * 32 + "00"},
        }
        groups = {"owner": [(1, 32), (34, 32)]}
        expected = {"owner": issuer}
        market_code._template_match(code, artifact, groups, expected)
        for bad_code in (code[:-1], code[:-1] + b"\x01", code[:34] + bytes(32) + code[-1:]):
            with self.assertRaises(ValueError):
                market_code._template_match(bad_code, artifact, groups, expected)
        for bad_words in ({"operator": issuer}, {"owner": bytes(32)}, {}):
            with self.assertRaises(ValueError):
                market_code._template_match(code, artifact, groups, bad_words)
