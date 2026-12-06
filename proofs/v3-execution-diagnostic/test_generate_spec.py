# SPDX-License-Identifier: AGPL-3.0-or-later
import hashlib
import json
from pathlib import Path
import unittest
from generate_spec import DOMAIN, build_spec


class DiagnosticSpecTest(unittest.TestCase):
    def test_rejects_invalid_chain_id(self):
        for chain_id in (0, -1, 256):
            with self.assertRaises(ValueError):
                build_spec(chain_id, b"", b"", b"")

    def test_rejects_invalid_minimum(self):
        for minimum in (0, -1, 2**64):
            with self.assertRaises(ValueError):
                build_spec(184, b"", b"", b"", minimum_user_gas_price=minimum)

    def test_matches_independent_chain4_fixture(self):
        fixture = Path(__file__).resolve().parents[2] / "crates/ranvier-aptos-executor/fixtures/v3-diagnostic-spec"
        spec = build_spec(4, *(fixture.joinpath(name).read_bytes() for name in
                               ("verifier.bcs", "features.bcs", "gas-v2.bcs")))
        self.assertEqual(spec, (fixture / "spec.bcs").read_bytes())
        self.assertEqual(hashlib.sha3_256(DOMAIN + spec).digest(), (fixture / "spec-digest.bin").read_bytes())
        vector = json.loads((fixture / "v3-spec-commitment.json").read_text())
        policy = bytes.fromhex(vector["exit_policy_bcs_hex"])
        with_policy = build_spec(4, *(fixture.joinpath(name).read_bytes() for name in
                                      ("verifier.bcs", "features.bcs", "gas-v2.bcs")), exit_policy=policy)
        self.assertEqual(with_policy.hex(), vector["spec_bcs_hex"])
        self.assertEqual(hashlib.sha3_256(DOMAIN + with_policy).hexdigest(), vector["spec_sha3_256_hex"])
        with self.assertRaises(ValueError):
            build_spec(4, b"", b"", b"", exit_policy=b"short")


if __name__ == "__main__":
    unittest.main()
