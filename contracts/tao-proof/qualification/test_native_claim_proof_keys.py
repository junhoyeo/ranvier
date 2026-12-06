# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline layout/key derivation checks; no chain state or finality claim."""
import copy
import json
import unittest
from pathlib import Path
import native_claim_proof_keys as k

class ClaimProofKeysTest(unittest.TestCase):
    def test_independently_checked_solidity_mapping_slots(self):
        keys=k.keys()
        # Cross-checked separately with Foundry `cast index` for both maps.
        self.assertEqual(keys["spent_position_slot"],"0x9af1da263322da0ea33b4c1da69fd478ede0de0bb99d3fe2c5ce0ad8fa34f689")
        self.assertEqual(keys["spent_intent_slot"],"0x770bdd836b17ce88a7534893dbd8ffbca77513d5efeafdd9164aaf94ab41c76f")
        self.assertEqual(keys["recipient_account"],"0x26aa394eea5630e07c48ae0c9558cef7b99d880ec681799c0cf30e8886371da9c035f853fcd0f0589e30c9e2dc1a0f57"+"01"*32)
        self.assertEqual(len(bytes.fromhex(keys["spent_position"][2:])),116)
        self.assertEqual(len(bytes.fromhex(keys["recipient_account"][2:])),80)
        self.assertEqual(len(set(keys.values())),len(keys))
    def test_layout_checks_slot_offset_and_type(self):
        rows=[{"label":"spentPosition","slot":"20","offset":0,"type":"p"},
            {"label":"spentIntent","slot":"21","offset":0,"type":"i"},
            {"label":"paidWithdrawals","slot":"22","offset":0,"type":"u"},
            {"label":"paidRefunds","slot":"22","offset":16,"type":"u"}]
        layout={"storage":rows,"types":{"p":{"label":"mapping(uint64 => mapping(uint64 => bool))"},
            "i":{"label":"mapping(bytes32 => bool)"},"u":{"label":"uint128"}}}
        k.check_layout(layout)
        for index,key,value in ((0,"slot","19"),(1,"slot","20"),(2,"offset",16),(3,"offset",0)):
            altered=copy.deepcopy(layout); altered["storage"][index][key]=value
            with self.subTest(index=index),self.assertRaises(ValueError): k.check_layout(altered)
        bad=copy.deepcopy(layout); bad["types"]["i"]["label"]="mapping(uint64 => bool)"
        with self.assertRaises(ValueError): k.check_layout(bad)
    def test_local_forge_artifact_only_if_present(self):
        path=Path(__file__).resolve().parents[1]/"out/NativePublicationRedemption.sol/NativePublicationRedemption.json"
        if not path.exists(): self.skipTest("local Forge artifact unavailable")
        data=json.loads(path.read_bytes())
        self.assertTrue(data["metadata"]["compiler"]["version"].startswith("0.8.30+"))
        k.check_layout(data["storageLayout"])

if __name__=="__main__": unittest.main()
