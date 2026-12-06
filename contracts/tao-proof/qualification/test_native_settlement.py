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
    def setUp(self):
        # A test-only signer: never produce signatures from the real dev key.
        signer = n.core.run.Account.from_key(bytes.fromhex("11" * 32))
        signer_patch = patch.object(n.core.run, "ALITH", signer)
        signer_patch.start()
        self.addCleanup(signer_patch.stop)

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
            evidence_patch = patch.object(n, "DEPOSIT_EVIDENCE", directory)
            evidence_patch.start()
            self.addCleanup(evidence_patch.stop)
            self.assertEqual(n.DEPOSIT_INBOX, "0x5eBA1C5821de8FC5DB70336b286C226120dFf497")
            self.assertEqual(n.core.OWNER.hex(), "76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554")
            self.assertEqual(n.core.SPONSOR.hex(), "9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6")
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
                context = n.DepositAuthorizationContext(2, index, good["signed_tx_hash"])
                path.write_text(json.dumps(good))
                with self.assertRaises(ValueError): n.verify_dev_raw(good["signed_raw"], directory)
                n.verify_dev_raw(good["signed_raw"], directory, deposit_context=context)
                wrong_start = journal_for(dict(request, nonce=9+index))
                path.write_text(json.dumps(wrong_start))
                with self.assertRaises(ValueError):
                    n.verify_dev_raw(wrong_start["signed_raw"], directory,
                        deposit_context=n.DepositAuthorizationContext(9,index,wrong_start["signed_tx_hash"]))
                path.write_text(json.dumps(good))
                with self.assertRaises(ValueError):
                    n.verify_dev_raw(good["signed_raw"], directory,
                        deposit_context=n.DepositAuthorizationContext(3, index, good["signed_tx_hash"]))
                for wrong_context in (n.DepositAuthorizationContext(2, 1-index, good["signed_tx_hash"]),
                        n.DepositAuthorizationContext(2, index, "0x" + "00"*32)):
                    with self.assertRaises(ValueError):
                        n.verify_dev_raw(good["signed_raw"], directory, deposit_context=wrong_context)
                for changes in ({"nonce":request["nonce"]+1}, {"value":request["value"]+1},
                        {"to":"0x0000000000000000000000000000000000000001"},
                        {"data":n.core.run.data("append(bytes32)", bytes(32))},
                        {"gas":request["gas"]+1}, {"gasPrice":request["gasPrice"]+1},
                        {"chainId":1}):
                    bad = journal_for(dict(request, **changes))
                    path.write_text(json.dumps(bad))
                    bad_context = n.DepositAuthorizationContext(2, index, bad["signed_tx_hash"])
                    with self.assertRaises(ValueError): n.verify_dev_raw(bad["signed_raw"], directory, deposit_context=bad_context)
                for key, value in (("chain_id", 1), ("chain_id", True), ("chain_id", 42.0),
                        ("sender", "wrong"), ("nonce", 99), ("nonce", float(request["nonce"])),
                        ("to", "wrong"), ("value", 1), ("value", float(request["value"])),
                        ("input_sha256", "wrong")):
                    bad = dict(good, **{key:value})
                    path.write_text(json.dumps(bad))
                    with self.assertRaises(ValueError): n.verify_dev_raw(good["signed_raw"], directory, deposit_context=context)
                # Reject a malleated high-S signature and noncanonical RLP
                # even when the journal and proposed hash match the bytes.
                fields = n.rlp.decode(bytes.fromhex(good["signed_raw"][2:]))
                order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
                high = list(fields)
                high[6] = (120 if int.from_bytes(high[6], "big") == 119 else 119).to_bytes(1, "big")
                high_s = order - int.from_bytes(high[8], "big")
                high[8] = high_s.to_bytes((high_s.bit_length()+7)//8, "big")
                leading_zero = list(fields)
                leading_zero[0] = b"\x00" + leading_zero[0]
                for malformed in (n.rlp.encode(high), n.rlp.encode(leading_zero), b"\xc0"):
                    altered = dict(good, signed_raw="0x"+malformed.hex(),
                        signed_tx_hash="0x"+n.core.keccak(malformed).hex())
                    path.write_text(json.dumps(altered))
                    ctx = n.DepositAuthorizationContext(2, index, altered["signed_tx_hash"])
                    with self.assertRaises(Exception): n.verify_dev_raw(altered["signed_raw"], directory, deposit_context=ctx)
                path.write_text(json.dumps(good))
                # Normal transport supplies no context, so no deposit can be sent.
                class Native: ALLOWED = set()
                node = n.CheckedNode(Native(), None, n.RUN_DIR, directory)
                with self.assertRaises(ValueError):
                    node.batch([("eth_sendRawTransaction", [good["signed_raw"]])])
                duplicate = directory / "verifier-intent.json"
                duplicate.write_text(json.dumps(good))
                with self.assertRaises(ValueError): n.verify_dev_raw(good["signed_raw"], directory, deposit_context=context)
                path.unlink()
                with self.assertRaises(ValueError): n.verify_dev_raw(good["signed_raw"], directory, deposit_context=context)
                duplicate.unlink()

    def test_offline_signed_intent_uses_only_snapshot_and_explicit_pins(self):
        import hashlib
        signer = n.core.run.ALITH
        inbox = n.core.to_checksum_address("0x" + "ab" * 20)
        calldata = bytes.fromhex("12345678" + "12" * 32)
        params = dict(signer=signer.address, chain_id=1337, nonce=3, inbox=inbox,
            value=123, calldata=calldata, gas_price=7, gas=100000)
        signed = signer.sign_transaction(dict(chainId=1337, nonce=3, to=inbox,
            value=123, data=calldata, gasPrice=7, gas=100000))
        raw = bytes(signed.raw_transaction)
        digest = "0x" + n.core.keccak(raw).hex()
        intent = dict(chain_id=1337, sender=signer.address, nonce=3, to=inbox,
            value=123, input_sha256=hashlib.sha256(calldata).hexdigest(),
            signed_raw="0x"+raw.hex(), signed_tx_hash=digest)
        snapshot = json.dumps(intent).encode()
        with patch.object(type(signer), "sign_transaction", side_effect=AssertionError("signing forbidden")), \
             patch.object(n.core.run.Account, "sign_transaction", side_effect=AssertionError("signing forbidden")):
            self.assertEqual(n.verify_signed_deposit_intent(snapshot, **params), digest)
            for key, value in (("signer", "0x"+"55"*20), ("chain_id", 42), ("nonce", 4),
                    ("inbox", "0x"+"55"*20), ("value", 124), ("calldata", b"wrong"),
                    ("gas_price", 8), ("gas", 100001)):
                with self.subTest(pin=key), self.assertRaises(Exception):
                    n.verify_signed_deposit_intent(snapshot, **dict(params, **{key:value}))
            for key, value in (("chain_id", True), ("nonce", 3.0), ("value", True),
                    ("sender", "wrong"), ("to", "wrong"), ("input_sha256", "wrong"),
                    ("signed_tx_hash", "0x"+"00"*32)):
                with self.subTest(field=key), self.assertRaises(Exception):
                    n.verify_signed_deposit_intent(json.dumps(dict(intent, **{key:value})).encode(), **params)
            fields = n.rlp.decode(raw)
            order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
            high = list(fields)
            high_v = int.from_bytes(high[6], "big")
            high[6] = (2710 if high_v == 2709 else 2709).to_bytes(len(high[6]), "big")
            high_s = order - int.from_bytes(high[8], "big")
            high[8] = high_s.to_bytes((high_s.bit_length()+7)//8, "big")
            bad_integer = list(fields); bad_integer[0] = b"\x00" + bad_integer[0]
            for altered in (n.rlp.encode(high), n.rlp.encode(bad_integer), b"\xc0"):
                forged = dict(intent, signed_raw="0x"+altered.hex(),
                    signed_tx_hash="0x"+n.core.keccak(altered).hex())
                with self.assertRaises(Exception):
                    n.verify_signed_deposit_intent(json.dumps(forged).encode(), **params)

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
