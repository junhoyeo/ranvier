# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Focused rejection tests for the offline finalized-payout verifier."""
import argparse
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("verify_finalized_payout.py")
sys.path.insert(0, str(SCRIPT.parent))
spec = importlib.util.spec_from_file_location("verify_finalized_payout", SCRIPT)
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)


class FinalizedPayoutBindingTests(unittest.TestCase):
    def base_capture(self, root, mutate=None):
        artifact_path = root / "mock-vault-artifact.json"
        artifact_path.write_text("{}")
        vault = "0x" + "11" * 20
        inbox = "0x" + "22" * 20
        deployment = {
            "vault": vault,
            "inbox": inbox,
            "vault_artifact_sha256": verifier.sha(artifact_path),
            "native_vault_account": verifier.hx(hashlib.blake2b(b"evm:" + verifier.raw(vault), digest_size=32).digest()),
        }
        leaf = {
            "instance": "0x" + "33" * 32,
            "epoch": 0,
            "height": 3,
            "index": 0,
            "intent": "0x" + "44" * 32,
            "kind": 0,
            "amount": 40_000,
            "beneficiary": "0x" + "55" * 32,
        }
        receipt = {"transactionHash": "0x" + "66" * 32}
        deployment_path, outbox_path, receipt_path = root / "deployment.json", root / "outbox.json", root / "receipt.json"
        deployment_path.write_text(json.dumps(deployment))
        outbox_path.write_text(json.dumps([leaf]))
        receipt_path.write_text(json.dumps(receipt))
        capture = root / "capture"
        capture.mkdir()
        layout_rows = [{"label": name, "slot": slot, "offset": offset}
                       for name, (slot, offset) in verifier.expected_layout().items()]
        layout_path = capture / "forge-storage-layout.json"
        layout_path.write_text(json.dumps({"storage": layout_rows}))
        normalized = verifier.normalized_leaf(leaf)
        meta = {
            "deployment": str(deployment_path), "deployment_sha256": verifier.sha(deployment_path),
            "outbox": str(outbox_path), "outbox_sha256": verifier.sha(outbox_path),
            "claim_receipt": str(receipt_path), "claim_receipt_sha256": verifier.sha(receipt_path),
            "leaf": normalized, "native_vault_account": deployment["native_vault_account"],
            "beneficiary": normalized["beneficiary"], "transaction_hash": receipt["transactionHash"],
            "keys": verifier.expected_keys(deployment, normalized, 0),
            "layout": {"command": ["forge", "inspect", "AggregateNativeJmtVaultV3", "storage-layout", "--json"],
                       "path": layout_path.name, "sha256": verifier.sha(layout_path)},
        }
        if mutate:
            mutate(meta, layout_path)
            meta["layout"]["sha256"] = verifier.sha(layout_path)
        (capture / "receipt.json").write_text(json.dumps(receipt))
        (capture / "capture.json").write_text(json.dumps(meta))
        verifier.manifest(capture)
        finality = root / "finality"
        finality.mkdir()
        (finality / "capture.json").write_text(json.dumps({
            "genesis": "0x3b583a9dd0bc8348551c8595b88b0b9da166f2c6a78383cd2a268abd61133650",
            "finalized_head": "0x" + "77" * 32,
        }))
        (finality / "export.bin").write_bytes(b"finality")
        verifier.manifest(finality)
        return argparse.Namespace(
            capture=capture, finality_capture=finality, out=root / "out",
            finality=root / "finality-binary", membership=root / "membership-binary",
            frontier_receipt=root / "receipt-binary"), artifact_path

    def assert_rejected_before_finality(self, mutate, message):
        with tempfile.TemporaryDirectory() as directory:
            args, artifact_path = self.base_capture(Path(directory), mutate)
            with patch.object(verifier, "artifact", return_value=artifact_path), \
                 patch.object(verifier, "ancestor", side_effect=AssertionError("reached finality subprocess")):
                with self.assertRaisesRegex(ValueError, message):
                    verifier.verify(args)

    def test_rejects_substituted_captured_beneficiary_before_finality(self):
        self.assert_rejected_before_finality(
            lambda meta, _: meta.__setitem__("beneficiary", "0x" + "aa" * 32),
            "beneficiary binding mismatch")

    def test_rejects_substituted_captured_native_vault_before_finality(self):
        self.assert_rejected_before_finality(
            lambda meta, _: meta.__setitem__("native_vault_account", "0x" + "aa" * 32),
            "native vault binding mismatch")

    def test_rejects_substituted_captured_vault_storage_key_before_finality(self):
        self.assert_rejected_before_finality(
            lambda meta, _: meta["keys"].__setitem__("state", "0x" + "00" * 32),
            "capture static key binding mismatch")

    def test_rejects_outbox_leaf_mismatch_before_finality(self):
        self.assert_rejected_before_finality(
            lambda meta, _: meta["leaf"].__setitem__("intent", "0x" + "aa" * 32),
            "capture leaf does not match original outbox")

    def test_rejects_falsified_layout_slot_before_finality(self):
        def falsify(_, layout_path):
            layout = json.loads(layout_path.read_text())
            layout["storage"][0]["slot"] = 99
            layout_path.write_text(json.dumps(layout))
        self.assert_rejected_before_finality(falsify, "captured compiler layout mismatch")

    def test_authenticated_length_must_fit_captured_prefix_inventory(self):
        deployment = {"vault": "0x" + "11" * 20, "inbox": "0x" + "22" * 20}
        leaf = verifier.normalized_leaf({"instance": "0x" + "33" * 32, "epoch": 0, "height": 0, "index": 0,
                                         "intent": "0x" + "44" * 32, "kind": 0, "amount": 0,
                                         "beneficiary": "0x" + "55" * 32})
        meta = {"keys": verifier.expected_keys(deployment, leaf, 0)}
        with self.assertRaisesRegex(ValueError, "exceeds captured prefix inventory"):
            verifier.checked_dynamic_keys(deployment, leaf, meta, 2**64 - 1)

    def test_compiler_ast_build_is_offline(self):
        seen = []
        vault = {"deployedBytecode": {"object": "0x00", "immutableReferences": {
            "1": [{"start": 0, "length": 32}], "2": [{"start": 32, "length": 32}],
        }}}
        def fake_build(command, **_):
            seen.append(command)
            out = Path(command[command.index("--out") + 1])
            build = Path(command[command.index("--build-info-path") + 1])
            target = out / "AggregateNativeJmtVaultV3.sol"
            target.mkdir(parents=True)
            (target / "AggregateNativeJmtVaultV3.json").write_text(json.dumps(vault))
            build.mkdir(parents=True)
            ast = {"nodeType": "SourceUnit", "nodes": [
                {"nodeType": "VariableDeclaration", "name": "ED_RESERVE", "mutability": "immutable", "stateVariable": True, "id": 1},
                {"nodeType": "VariableDeclaration", "name": "INBOX", "mutability": "immutable", "stateVariable": True, "id": 2},
            ]}
            (build / "ast.json").write_text(json.dumps(ast))
        with patch.object(verifier.subprocess, "check_call", side_effect=fake_build):
            _, groups = verifier.compiler_immutable_ranges(vault)
        self.assertIn("--offline", seen[0])
        self.assertEqual(set(groups), {"ED_RESERVE", "INBOX"})

    def test_layout_inspection_isolates_deployment_artifacts(self):
        rows = [{"label": name, "slot": slot, "offset": offset}
                for name, (slot, offset) in verifier.expected_layout().items()]
        seen = []
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory)
            pinned = destination / "deployment-out"
            pinned.mkdir()
            original = pinned / "vault.json"
            original.write_bytes(b"deployment-pinned artifact")

            def inspect(command, **kwargs):
                env = kwargs["env"]
                self.assertEqual(env["FOUNDRY_OFFLINE"], "true")
                out, cache = Path(env["FOUNDRY_OUT"]), Path(env["FOUNDRY_CACHE_PATH"])
                self.assertNotEqual(out, pinned)
                self.assertEqual(out.parent, cache.parent)
                self.assertTrue(out.parent.is_dir())
                out.mkdir()
                (out / "vault.json").write_bytes(b"inspect output with different source maps")
                seen.append(out.parent)
                return json.dumps({"storage": rows})

            with patch.dict(verifier.os.environ, {"FOUNDRY_OUT": str(pinned)}), \
                 patch.object(verifier.subprocess, "check_output", side_effect=inspect):
                layout = verifier.store_layout(destination)
            self.assertEqual(original.read_bytes(), b"deployment-pinned artifact")
            self.assertEqual(layout["sha256"], verifier.sha(destination / layout["path"]))
            self.assertEqual(len(seen), 1)
            self.assertFalse(seen[0].exists())


if __name__ == "__main__":
    unittest.main()
