# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mock-only native transport checks. No node or transaction is used."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import native_settlement as n

class NativeSettlementTest(unittest.TestCase):
    def test_only_journalled_dev_transaction_can_be_broadcast(self):
        request = dict(chainId=42, nonce=0, gas=10_000_000, gasPrice=20_000_000_000, data="0x6000", value=0)
        raw = bytes(n.core.run.ALITH.sign_transaction(request).raw_transaction)
        raw_hex = "0x"+raw.hex(); digest = "0x"+n.core.keccak(raw).hex()
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            with self.assertRaises(ValueError): n.verify_dev_raw(raw_hex,directory)
            entry=json.dumps({"signed_raw":raw_hex,"signed_tx_hash":digest})
            (directory/"verifier-intent.json").write_text(entry)
            n.verify_dev_raw(raw_hex,directory)
            (directory/"vault-intent.json").write_text(entry)
            with self.assertRaises(ValueError): n.verify_dev_raw(raw_hex,directory)
            (directory/"vault-intent.json").unlink()
            bad = bytearray(raw); bad[-1] ^= 1
            with self.assertRaises(Exception): n.verify_dev_raw("0x"+bad.hex(),directory)
            wrong_chain = dict(request,chainId=1)
            bad_raw = n.core.run.ALITH.sign_transaction(wrong_chain).raw_transaction
            with self.assertRaises(ValueError): n.verify_dev_raw("0x"+bad_raw.hex(),directory)

    def test_checked_node_receives_the_hash_validated_manifest_snapshot(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp); manifest=directory/"native-chain.json"
            meta={"pid":47161,"supervisor_pid":47160,"binary_sha256":n.NODE_SHA256,
                "spec_sha256":n.SPEC_SHA256,"runtime_sha256":n.core.WASM_SHA256,
                "authority":"//One","rpc_port":55998,"sandbox_profile":"test-profile"}
            original=json.dumps(meta).encode(); manifest.write_bytes(original)
            class Node:
                def rpc(self,method,*args):
                    if method == "state_getRuntimeVersion":
                        return {"specVersion":498,"stateVersion":1,"transactionVersion":2}
                    if method == "state_getStorageHash": return n.core.LIVE_CODE_HASH
                    raise AssertionError(method)
            class Native:
                PROFILE="test-profile"
                def checked_node(self,path,validated_meta=None):
                    self_meta=validated_meta
                    manifest.write_bytes(b"{}")  # mutate the original after validation
                    self.assert_meta(self_meta)
                    return Node()
            native=Native(); native.assert_meta=lambda value: self.assertEqual(value,meta)
            class Live:
                def check_identity(self,node): return None
            with patch.object(n,"RUN_META_SHA256",hashlib.sha256(original).hexdigest()):
                self.assertIsInstance(n.CheckedNode(native,Live(),directory,directory).checked(),Node)

    def test_output_path_must_be_under_fixed_run(self):
        self.assertTrue(n.in_run(n.RUN_DIR / "new-evidence").is_relative_to(n.RUN_DIR))
        with self.assertRaises(ValueError): n.in_run(Path("/tmp/unrelated"))

    def test_unapproved_rpc_is_rejected_before_transport(self):
        class Native: ALLOWED = {"eth_chainId"}
        node = n.CheckedNode(Native(),None,n.RUN_DIR,n.RUN_DIR)
        with self.assertRaises(ValueError): node.batch([("author_insertKey",[])])

if __name__ == "__main__": unittest.main()
