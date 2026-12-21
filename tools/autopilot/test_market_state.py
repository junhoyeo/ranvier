#!/usr/bin/env -S uv run --offline --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline layout/key tests for authenticated Autopilot market state."""

import importlib.util
import unittest

if importlib.util.find_spec("eth_abi") is None:
    raise unittest.SkipTest("Use the offline Autopilot Python environment")

import market_state as state


class MarketStateTests(unittest.TestCase):
    def test_packed_slots_decode_solidity_little_endian_fields(self):
        word = (11 | (22 << 64) | (33 << 128) | (44 << 192)).to_bytes(32, "big")
        self.assertEqual(
            state._packed(word),
            {"usdc": 11, "btc": 22, "makerUsdc": 33, "makerBtc": 44},
        )

    def test_mapping_slots_are_domain_separated(self):
        identifier = bytes.fromhex("aa" * 32)
        self.assertNotEqual(state._map_slot(identifier, 0), state._map_slot(identifier, 3))
        self.assertNotEqual(state._map_slot(identifier, 0), state._map_slot(bytes(32), 0))

    def test_expected_keys_bind_address_statement_and_role(self):
        identifier = bytes.fromhex("aa" * 32)
        registry = state._expected_keys("0x" + "11" * 20, identifier, "registry")
        market = state._expected_keys("0x" + "11" * 20, identifier, "market")
        self.assertEqual(set(registry), {"statement"})
        self.assertEqual(set(market), {"balances", "counters", "pendingPreRoot", "settled", "risk"})
        self.assertNotEqual(registry["statement"], market["settled"])

    def test_statement_requires_explicit_verified_archive_kind(self):
        with self.assertRaisesRegex(ValueError, "kind"):
            state._statement({})


if __name__ == "__main__":
    unittest.main()
