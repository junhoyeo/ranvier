# SPDX-License-Identifier: AGPL-3.0-or-later
import hashlib
from pathlib import Path
import unittest
from generate_spec import DOMAIN, build_spec


class DiagnosticSpecTest(unittest.TestCase):
    def test_rejects_invalid_chain_id(self):
        for chain_id in (0, -1, 256):
            with self.assertRaises(ValueError):
                build_spec(chain_id, b"", b"", b"")

    def test_matches_independent_chain4_fixture(self):
        fixture = Path(__file__).resolve().parents[2] / "crates/ranvier-aptos-executor/fixtures/v3-diagnostic-spec"
        spec = build_spec(4, *(fixture.joinpath(name).read_bytes() for name in
                               ("verifier.bcs", "features.bcs", "gas-v2.bcs")))
        self.assertEqual(spec, (fixture / "spec.bcs").read_bytes())
        self.assertEqual(hashlib.sha3_256(DOMAIN + spec).digest(), (fixture / "spec-digest.bin").read_bytes())


if __name__ == "__main__":
    unittest.main()
