# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
import hashlib
import unittest
from unittest.mock import patch

import native_deposit_provisional as gate

BLOCK = "0x" + "ab" * 32
ROOT = "0x" + "cd" * 32
CODE = {name: name.encode() for name in gate.outcome.CODE_SHA256}
DIGESTS = {name: hashlib.sha256(value).hexdigest() for name, value in CODE.items()}
WASM = b"runtime"


class FakeNode:
    def __init__(self):
        self.keys = gate._keys()
        self.values = {key: None for key in self.keys.values()}
        for name, value in {**gate.ACCOUNTS, **CODE, "runtime": WASM,
            "vault_slot_9": gate.core.GENESIS, "inbox_slot_0": (1).to_bytes(32, "big")}.items():
            self.values[self.keys[name]] = "0x" + value.hex()
        self.calls = []
        self.head = BLOCK
        self.pending = "0x2"

    def batch(self, calls):
        self.calls.append(("batch", calls))
        return [{"jsonrpc": "2.0", "id": i, "result": self.rpc(method, *args)}
            for i, (method, args) in enumerate(calls)]

    def rpc(self, method, *args):
        self.calls.append((method, args))
        if method == "chain_getBlockHash": return gate.core.L1_GENESIS if args == (0,) else self.head
        if method == "eth_chainId": return "0x2a"
        if method == "chain_getHeader": return {"stateRoot": ROOT, "number": "0x201"}
        if method == "state_getRuntimeVersion": return {"specVersion": 498, "stateVersion": 1, "transactionVersion": 2}
        if method == "state_getStorage": return self.values[args[0]]
        if method == "eth_getTransactionCount": return "0x2" if args[1] == "latest" else self.pending
        raise AssertionError(method)


class ProvisionalTest(unittest.TestCase):
    def setUp(self):
        self.node = FakeNode()
        self.code_patch = patch.object(gate.outcome, "CODE_SHA256", DIGESTS)
        self.wasm_patch = patch.object(gate.core, "WASM_SHA256", hashlib.sha256(WASM).hexdigest())
        self.code_patch.start(); self.wasm_patch.start()
        self.addCleanup(self.code_patch.stop); self.addCleanup(self.wasm_patch.stop)

    def test_snapshot_pins_every_storage_read(self):
        report = gate._snapshot(self.node)
        self.assertEqual(report["base_nonce"], 2)
        self.assertEqual(report["state_root"], ROOT)
        self.assertIn("NOT authenticated", report["scope"])
        batches = [calls for method, calls in self.node.calls if method == "batch"]
        self.assertEqual(len(batches), 1)
        reads = [args for method, args in batches[0] if method == "state_getStorage"]
        self.assertEqual(len(reads), len(gate.outcome.PROOF_SHA256))
        self.assertTrue(all(args[1] == BLOCK for args in reads))
        self.assertEqual(batches[0][2], ("chain_getHeader", [BLOCK]))
        self.assertEqual(batches[0][3], ("state_getRuntimeVersion", [BLOCK]))
        self.assertEqual(batches[0][-1], ("chain_getBlockHash", []))
        self.assertNotIn("eth_call", [method for method, _ in self.node.calls])

    def test_tamper_rejected(self):
        for name in ("alith_account", "vault_account", "alith_alias", "vault_slot_9", "inbox_prefix_0", "runtime", "vault_code"):
            with self.subTest(name=name):
                node = FakeNode(); node.values[node.keys[name]] = "0x00"
                with self.assertRaises(ValueError): gate._snapshot(node)

    def test_bad_batch_response_rejected(self):
        for kind in ("error", "duplicate", "missing", "reordered"):
            with self.subTest(kind=kind):
                node = FakeNode(); original = node.batch
                def bad(calls):
                    rows = original(calls)
                    if kind == "error": rows[0] = {"jsonrpc": "2.0", "id": 0, "error": {"code": -1}}
                    elif kind == "duplicate": rows[1]["id"] = 0
                    elif kind == "missing": rows[0].pop("result")
                    else: rows[0], rows[1] = rows[1], rows[0]
                    return rows
                node.batch = bad
                with self.assertRaisesRegex(ValueError, "snapshot batch response"): gate._snapshot(node)

    def test_pending_nonce_rejected(self):
        self.node.pending = "0x3"
        with self.assertRaisesRegex(ValueError, "nonce mismatch"): gate._snapshot(self.node)

    def test_head_change_rejected(self):
        node = self.node; original = node.rpc; count = 0
        def rpc(method, *args):
            nonlocal count
            if method == "chain_getBlockHash" and not args:
                count += 1
                if count == 2: return "0x" + "ef" * 32
            return original(method, *args)
        node.rpc = rpc
        with self.assertRaisesRegex(ValueError, "head changed"): gate._snapshot(node)

    def test_historical_verification_is_required_first(self):
        with patch.object(gate.outcome, "verify", side_effect=ValueError("bad proof")), \
             patch.object(gate.native, "load_pinned_runner") as load:
            with self.assertRaisesRegex(ValueError, "bad proof"):
                gate.validate(None, None, None, None, None)
            load.assert_not_called()

if __name__ == "__main__": unittest.main()
