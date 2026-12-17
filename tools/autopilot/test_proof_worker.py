#!/usr/bin/env python3
"""Focused safety tests for proof_worker; these never invoke an SP1 prover."""

import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

WORKER = Path(__file__).with_name("proof_worker.py")
SPEC = importlib.util.spec_from_file_location("proof_worker", WORKER)
worker = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(worker)


class WorkerTest(unittest.TestCase):
    def write_json(self, path, value):
        worker.atomic_json(path, value)

    def test_queued_job_without_operator_pins_is_blocked(self):
        with tempfile.TemporaryDirectory() as raw:
            data = Path(raw)
            artifact = data / "execution"
            artifact.mkdir()
            job_id = "a" * 64
            self.write_json(
                data / "jobs" / f"{job_id}.json",
                {
                    "id": job_id,
                    "txHash": "0x" + "b" * 64,
                    "preRoot": "0x" + "c" * 64,
                    "postRoot": "0x" + "d" * 64,
                    "artifacts": str(artifact),
                    "status": "queued",
                },
            )
            with patch("sys.argv", ["proof_worker.py", "--data", str(data), "--once"]):
                worker.main()
            result = json.loads((data / "jobs" / f"{job_id}.json").read_text())
            self.assertEqual(result["status"], "blocked")
            self.assertIn("proof input manifest", result["error"])

    def test_atomic_json_replaces_complete_document(self):
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "jobs" / "x.json"
            worker.atomic_json(path, {"state": "one"})
            worker.atomic_json(path, {"state": "two", "value": [1, 2]})
            self.assertEqual(json.loads(path.read_text()), {"state": "two", "value": [1, 2]})

    def test_profile_rejects_batch_v1_and_mismatched_pins(self):
        config = {
            "profile": {
                "kind": "ranvier-v3-generic",
                "genesisRoot": "0x" + "1" * 64,
                "profileSha3": "0x" + "2" * 64,
                "specCommitment": "0x" + "3" * 64,
            }
        }
        manifest = {
            "profile": {
                "kind": "BATCH_V1",
                "genesisRoot": "0x" + "1" * 64,
                "profileSha3": "0x" + "2" * 64,
                "specCommitment": "0x" + "3" * 64,
            }
        }
        with self.assertRaises(worker.Hold):
            worker.profile_matches(manifest, config)

    def test_digest_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as raw:
            artifact = Path(raw)
            payload = artifact / "request.bcs"
            payload.write_bytes(b"signed")
            with self.assertRaises(worker.Hold):
                worker.checked_file(
                    {"path": "request.bcs", "sha256": hashlib.sha256(b"other").hexdigest()},
                    artifact,
                    "signedRequest",
                )

    def test_operator_binary_without_matching_pin_is_rejected(self):
        with tempfile.TemporaryDirectory() as raw:
            binary = Path(raw) / "runner"
            binary.write_bytes(b"not-the-pinned-runner")
            with self.assertRaises(worker.Hold):
                worker.pinned_config_file({"runner": str(binary), "runnerSha256": "0" * 64}, "runner")

    def test_deployment_requires_operator_pins_and_exact_public_values(self):
        deployment = {
            "chainId": 42,
            "vault": "0x" + "a" * 40,
            "queue": "0x" + "b" * 40,
            "instance": "0x" + "c" * 64,
            "executionSpecDigest": "0x" + "d" * 64,
        }
        decoded = dict(deployment)
        worker.deployment_matches({"deployment": deployment}, {"deployment": dict(deployment)}, decoded)
        decoded["executionSpecDigest"] = "0x" + "e" * 64
        with self.assertRaises(worker.Hold):
            worker.deployment_matches({"deployment": deployment}, {"deployment": dict(deployment)}, decoded)

    def test_policy_jobs_are_not_claimable_by_this_worker(self):
        with tempfile.TemporaryDirectory() as raw:
            data = Path(raw)
            job_id = "f" * 64
            self.write_json(
                data / "jobs" / f"{job_id}.json", {"id": job_id, "kind": "policy", "status": "queued"}
            )
            with patch("sys.argv", ["proof_worker.py", "--data", str(data), "--once"]):
                worker.main()
            result = json.loads((data / "jobs" / f"{job_id}.json").read_text())
            self.assertEqual(result["status"], "queued")

    def test_envelope_membership_and_da_commitment(self):
        payload = bytes.fromhex("0100000103616263")
        frame = b"request-prefix" + worker.bcs_bytes(payload)
        claim = dict(
            inputCount=1,
            keptCount=1,
            daCommitment="0x398aff741feca2db30b86544aa65988c331e847ffb086fc51dd221a62f3d276a",
        )
        worker.check_membership(b"abc", payload, frame, claim)
        with self.assertRaisesRegex(worker.Hold, "sole member"):
            worker.check_membership(b"xyz", payload, frame, claim)
        with self.assertRaisesRegex(worker.Hold, "DA commitment"):
            worker.check_membership(b"abc", payload, frame, dict(claim, daCommitment="0x" + "0" * 64))

    def test_settlement_acceptance_requires_actual_accepted_receipt(self):
        with tempfile.TemporaryDirectory() as raw:
            receipt = Path(raw) / "submit.json"
            with self.assertRaises(worker.Hold):
                worker.settlement_acceptance(receipt, "0x" + "1" * 64, "0x" + "2" * 64)
            worker.atomic_json(
                receipt.with_suffix(".accepted.json"), {"head": "0x" + "1" * 64, "receipt": "0xabc"}
            )
            self.assertEqual(
                worker.settlement_acceptance(receipt, "0x" + "1" * 64, "0x" + "2" * 64),
                receipt.with_suffix(".accepted.json"),
            )


if __name__ == "__main__":
    unittest.main()
