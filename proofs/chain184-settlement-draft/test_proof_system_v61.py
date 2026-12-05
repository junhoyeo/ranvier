"""Shared identity vector; codec test only, not proof verification."""
import hashlib
from pathlib import Path
import unittest
from encode import SP1_GROTH16_V61_TAG

class ProofSystemV61(unittest.TestCase):
    def test_shared_vector(self):
        fixture = Path(__file__).resolve().parents[2] / "contracts/tao-proof/test/vectors/proof-system-v61.hex"
        self.assertEqual("0x" + hashlib.sha256(SP1_GROTH16_V61_TAG).hexdigest(), fixture.read_text().strip())

if __name__ == "__main__":
    unittest.main()
