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

    def test_deposit_journals_authorize_only_the_fixed_signed_calls(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            context = n.DepositAuthorizationContext(start_nonce=2)
            for index, (receiver, amount) in enumerate(((n.core.OWNER, 100_000),
                    (n.core.SPONSOR, 1_000_000_000))):
                payload = n.core.run.data("append(bytes32)", receiver)
                request = dict(chainId=42, nonce=2 + index, gas=10_000_000,
                    gasPrice=20_000_000_000, to=n.DEPOSIT_INBOX, data=payload,
                    value=amount * n.core.WEI_PER_RAO)
                def journal_for(req):
                    raw = bytes(n.core.run.ALITH.sign_transaction(req).raw_transaction)
                    return {"chain_id":req["chainId"], "sender":n.core.run.ALITH.address,
                        "nonce":req["nonce"], "to":req["to"], "value":req["value"],
                        "input_sha256":hashlib.sha256(bytes.fromhex(req["data"][2:])).hexdigest(),
                        "signed_raw":"0x"+raw.hex(), "signed_tx_hash":"0x"+n.core.keccak(raw).hex()}
                path = directory / f"deposit-{index}-intent.json"
                good = journal_for(request)
                path.write_text(json.dumps(good))
                with self.assertRaises(ValueError): n.verify_dev_raw(good["signed_raw"], directory)
                n.verify_dev_raw(good["signed_raw"], directory, deposit_context=context)
                with self.assertRaises(ValueError):
                    n.verify_dev_raw(good["signed_raw"], directory,
                        deposit_context=n.DepositAuthorizationContext(start_nonce=3))
                for changes in ({"nonce":request["nonce"]+1}, {"value":request["value"]+1},
                        {"to":"0x0000000000000000000000000000000000000001"},
                        {"data":n.core.run.data("append(bytes32)", bytes(32))},
                        {"gas":request["gas"]+1}, {"gasPrice":request["gasPrice"]+1},
                        {"chainId":1}):
                    bad = journal_for(dict(request, **changes))
                    path.write_text(json.dumps(bad))
                    with self.assertRaises(ValueError): n.verify_dev_raw(bad["signed_raw"], directory, deposit_context=context)
                for key, value in (("chain_id", 1), ("sender", "wrong"), ("nonce", 99),
                        ("to", "wrong"), ("value", 1), ("input_sha256", "wrong")):
                    bad = dict(good, **{key:value})
                    path.write_text(json.dumps(bad))
                    with self.assertRaises(ValueError): n.verify_dev_raw(good["signed_raw"], directory, deposit_context=context)
                path.write_text(json.dumps(good))
                duplicate = directory / "verifier-intent.json"
                duplicate.write_text(json.dumps(good))
                with self.assertRaises(ValueError): n.verify_dev_raw(good["signed_raw"], directory, deposit_context=context)
                path.unlink()
                with self.assertRaises(ValueError): n.verify_dev_raw(good["signed_raw"], directory, deposit_context=context)
                duplicate.unlink()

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
