# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import native_deposit_outcome as outcome

RUN = Path("/Users/junhoyeo/ranvier-worktrees/205-native-pilot-4bfd547f")
CAPTURE = RUN / "deployment-finality-8f8346d3"
MANIFEST = RUN / "settlement-evidence-aeae435/deployment.json"
PROOFS = RUN / "outcome-512-capture-205"


@unittest.skipUnless((PROOFS / "vault_slot_0.json").exists() and (RUN / "verifier-binaries").exists(),
    "requires the pinned private #205 evidence and verifier binaries")
class OutcomeVerificationTest(unittest.TestCase):
    def test_exact_inventory_verifies_cryptographically(self):
        result = outcome.verify(RUN,CAPTURE,MANIFEST,PROOFS)
        self.assertEqual(result["block"],outcome.BLOCK)
        self.assertEqual(result["state_root"],outcome.ROOT)
        self.assertEqual(result["proofs_verified"],42)

    def test_tampered_or_missing_proof_fails_before_ancestor_verification(self):
        for kind in ("tampered","missing"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                proofs = Path(tmp)/"proofs"
                shutil.copytree(PROOFS,proofs)
                target = proofs/"vault_slot_0.json"
                if kind == "tampered":
                    target.write_bytes(target.read_bytes()+b" ")
                else:
                    target.unlink()
                with patch.object(outcome.core,"verify_ancestor") as ancestor:
                    with self.assertRaises((ValueError,FileNotFoundError)):
                        outcome.verify(RUN,CAPTURE,MANIFEST,proofs)
                    ancestor.assert_not_called()

    def test_forged_proof_fails_even_if_its_digest_is_replaced(self):
        import hashlib
        import json
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            proofs = Path(tmp)/"proofs"
            shutil.copytree(PROOFS,proofs)
            target = proofs/"vault_slot_0.json"
            forged = json.loads(target.read_bytes())
            forged["result"]["proof"] = []
            payload = json.dumps(forged).encode()
            target.write_bytes(payload)
            pins = dict(outcome.PROOF_SHA256)
            pins["vault_slot_0"] = hashlib.sha256(payload).hexdigest()
            with patch.object(outcome,"PROOF_SHA256",pins):
                with self.assertRaises((subprocess.CalledProcessError,ValueError)):
                    outcome.verify(RUN,CAPTURE,MANIFEST,proofs)

    def test_wrong_authenticated_root_fails_before_slot_verification(self):
        bad = {"finalized_hash":outcome.BLOCK,"ancestor":{"block_hash":outcome.BLOCK,
            "block_number":512,"state_root":"0x"+"00"*32}}
        with patch.object(outcome.core,"verify_ancestor",return_value=bad), \
                patch.object(outcome.core,"optional_proved") as slot:
            with self.assertRaisesRegex(ValueError,"wrong authenticated outcome root"):
                outcome.verify(RUN,CAPTURE,MANIFEST,PROOFS)
            slot.assert_not_called()

    def test_tampered_capture_fails_before_proof_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture = Path(tmp)
            (capture/"capture.json").write_bytes((CAPTURE/"capture.json").read_bytes()+b" ")
            with patch.object(outcome.core,"verify_ancestor") as ancestor:
                with self.assertRaisesRegex(ValueError,"wrong pinned bytes"):
                    outcome.verify(RUN,capture,MANIFEST,PROOFS)
                ancestor.assert_not_called()


if __name__ == "__main__":
    unittest.main()
