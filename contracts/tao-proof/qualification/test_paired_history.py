# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline controls for the private-chain precompile probes."""
import unittest
from unittest.mock import patch

import paired_history as p


class Node:
    def __init__(self, pairing):
        self.pairing = pairing

    def batch(self, calls):
        request = calls[0][1][0]
        target = int(request["to"], 16)
        data = request["data"]
        if target == 6:
            return [{"error": {"data": "0x"}}]
        if target == 8 and data == "0x":
            return [{"result": "0x" + (1).to_bytes(32, "big").hex()}]
        if target == 8 and len(data) == 2 + 192 * 2:
            return [self.pairing]
        if target == 8 and len(data) == 2 + 160 * 2:
            return [{"error": {"message": "truncated"}}]
        raise AssertionError((target, data))


def known_answer(_node, address, _data):
    target = int(address, 16)
    if target in (7, 9):
        return "0x" + p.point(*p.double(p.ALT_BN128_G)).hex()
    if target == 5:
        return "0x" + bytes([pow(3, 0x010001, 97)]).hex()
    raise AssertionError(target)


class PairingProbe(unittest.TestCase):
    @patch.object(p, "call", side_effect=known_answer)
    def test_nonempty_pair_is_required(self, _call):
        valid = {"result": "0x" + (1).to_bytes(32, "big").hex()}
        report = {}
        p.mapping_probes(Node(valid), report)
        self.assertIn("pairing_0x08_identity_pair", report["precompile_probes"])
        for bad in ({"error": {"message": "failed"}}, {"result": "0x01"}, {"result": "0x" + bytes(32).hex()}):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "identity pairing mismatch"):
                p.mapping_probes(Node(bad), {})


if __name__ == "__main__":
    unittest.main()
