# SPDX-License-Identifier: AGPL-3.0-or-later
"""Disposable Anvil regression test for NativeStrategy's custody adapter."""

import importlib.util
from pathlib import Path
import shutil
import sys
import os
import json
import socket
import subprocess
import tempfile
import time
import unittest

if importlib.util.find_spec("eth_abi") is None:
    raise unittest.SkipTest("run with uv --with eth-account==0.13.7 --with xxhash==3.6.0")

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/autopilot"))
spec = importlib.util.spec_from_file_location("native_escrow", ROOT / "tools/autopilot/native_escrow.py")
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)


class NativeEscrowAnvilTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="ranvier-native-escrow-"))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.proc = subprocess.Popen(
            [
                "anvil",
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--chain-id",
                "31337",
                "--silent",
                "--no-cors",
            ]
        )
        self.rpc = f"http://127.0.0.1:{self.port}"
        for _ in range(40):
            try:
                native._rpc(self.rpc, "eth_chainId")
                break
            except Exception:
                time.sleep(0.1)
        else:
            self.fail("Anvil did not start")
        self.maker = native.Account.from_key(native.ANVIL_DEFAULT_KEY)
        self.alice = native.Account.create("native-escrow-alice")
        self.bob = native.Account.create("native-escrow-bob")
        # Disposable Anvil only: fund independently signed A/B test wallets.
        for account in (self.alice, self.bob):
            native._rpc(self.rpc, "anvil_setBalance", account.address, hex(100 * 10**18))
        native.deploy(
            self.dir,
            rpc=self.rpc,
            chain=None,
            instance="0x" + "01" * 32,
            genesis_root="0x" + "02" * 32,
            genesis_version=0,
            program_key="0x" + "03" * 32,
            maker=self.maker.address,
            owners=[self.alice.address, self.bob.address],
            seed_usdc=400_000_000,
            seed_btc=800_000,
        )
        self.adapter = native.escrow(self.dir, rpc=self.rpc)

    def tearDown(self):
        self.proc.terminate()
        self.proc.wait(timeout=10)
        shutil.rmtree(self.dir)

    def _send_as(self, account, payload, to):
        nonce = int(native._rpc(self.rpc, "eth_getTransactionCount", account.address, "pending"), 16)
        gas_price = int(native._rpc(self.rpc, "eth_gasPrice"), 16)
        gas = int(
            native._rpc(
                self.rpc, "eth_estimateGas", {"from": account.address, "to": to, "data": "0x" + payload.hex()}
            ),
            16,
        )
        signed = account.sign_transaction(
            {
                "chainId": 31337,
                "nonce": nonce,
                "gas": gas + 20_000,
                "gasPrice": gas_price,
                "to": native.to_checksum_address(to),
                "data": payload,
            }
        )
        tx_hash = native._rpc(self.rpc, "eth_sendRawTransaction", "0x" + signed.raw_transaction.hex())
        for _ in range(100):
            receipt = native._rpc(self.rpc, "eth_getTransactionReceipt", tx_hash)
            if receipt:
                break
            time.sleep(0.1)
        self.assertIsNotNone(receipt, "Anvil did not mine the signed test transaction")
        self.assertEqual(int(receipt["status"], 16), 1)
        return receipt

    def test_anchor_restart_recovers_intent_without_sending_twice(self):
        digest = "0x" + "77" * 32
        receipt = self.adapter.anchor(digest)
        journal = self.dir / ("native-anchor-" + digest[2:] + ".json")
        journal.unlink()  # crash after a signed broadcast, before writing the mined receipt
        nonce = native._rpc(self.rpc, "eth_getTransactionCount", self.maker.address, "latest")
        resumed = native.escrow(self.dir, rpc=self.rpc)
        self.assertEqual(resumed.anchor(digest), receipt)
        self.assertEqual(
            native._rpc(self.rpc, "eth_getTransactionCount", self.maker.address, "latest"), nonce
        )
        intent = journal.with_suffix(".submitted.json")
        body = json.loads(intent.read_text())
        body["value"] = 1
        intent.write_text(json.dumps(body))
        with self.assertRaisesRegex(ValueError, "intent mismatch"):
            resumed.anchor(digest)

    def test_real_move_batch_survives_interrupted_proof_and_keeps_exit_available(self):
        from native_engine import Market, NATIVE, PACKAGES, SEED, Invalid
        from native_worker import KEY, process, reserve
        from unittest.mock import patch
        import threading

        binary = Path(os.environ.get("RANVIER_NATIVE_BINARY", NATIVE))
        packages = Path(os.environ.get("RANVIER_NATIVE_PACKAGES", PACKAGES))
        if not (binary.is_file() and packages.is_dir()):
            self.skipTest("Build the native market first")
        data = self.dir / "rvnm"
        alice = self.alice.address.lower()

        def reopen():
            return Market(
                data,
                binary,
                packages,
                capacity=1,
                maker=self.maker.address.lower(),
                owners=[alice],
                escrow=True,
            )

        m = reopen()
        self.addCleanup(m.close)
        native.deploy(
            data,
            rpc=self.rpc,
            chain=None,
            instance=m.instance,
            genesis_root=m.config["genesisRoot"],
            genesis_version=m.config["genesisVersion"],
            program_key=KEY,
            maker=m.maker,
            owners=[alice],
            seed_usdc=SEED[0],
            seed_btc=SEED[1],
        )
        e = native.escrow(data, rpc=self.rpc)
        m.attach(e)
        self._send_as(
            self.alice,
            native.call_data(e.token, "approve", [e.info["escrow"], 200000000]),
            e.info["usdcToken"],
        )
        deposit = self._send_as(
            self.alice, native.call_data(e.contract, "deposit", [200000000, 0]), e.info["escrow"]
        )
        s = m.post(alice, "deposits", {"txHash": deposit["transactionHash"]}, "deposit-a")
        self.assertEqual(s["usdc"], 200000000)
        with patch("native_worker._prove", side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                process(m, threading.Event(), 0)
        self.assertEqual(m.state(alice)["events"][0]["proof"]["status"], "held")
        checkpoint = m.ledger()["head"]
        m.close()
        resumed = reopen()
        self.addCleanup(resumed.close)
        resumed.attach(native.escrow(data, rpc=self.rpc))
        _, root, public, details = reserve(resumed, 0)
        self.assertEqual((details["firstEvent"], details["lastEvent"]), (1, 2))
        self.assertEqual(resumed.ledger()["head"], checkpoint)
        self.assertEqual(e.state(alice)["consumedDepositCount"], 0)
        self.assertEqual(
            resumed.post(alice, "deposits", {"txHash": deposit["transactionHash"]}, "deposit-a")["usdc"],
            200000000,
        )
        with self.assertRaisesRegex(Invalid, "Settlement in progress"):
            resumed.post(alice, "deposits", {"txHash": deposit["transactionHash"]}, "deposit-b")
        resumed.post(alice, "agent", {"automatic": False, "nonce": 0}, "stop-local")
        self._send_as(self.alice, native.call_data(e.contract, "requestRecovery", []), e.info["escrow"])
        (root / "expected.bin").write_bytes(public[:-1])
        with self.assertRaisesRegex(Invalid, "Sealed proof inputs changed"):
            reserve(resumed, 0)

    def test_two_wallet_exact_approvals_deposits_and_canonical_receipt_index(self):
        for account, usdc, btc in ((self.alice, 100_000_000, 0), (self.bob, 0, 200_000)):
            if usdc:
                self._send_as(
                    account,
                    native.call_data(self.adapter.token, "approve", [self.adapter.info["escrow"], usdc]),
                    self.adapter.info["usdcToken"],
                )
            if btc:
                self._send_as(
                    account,
                    native.call_data(self.adapter.token, "approve", [self.adapter.info["escrow"], btc]),
                    self.adapter.info["btcToken"],
                )
            self._send_as(
                account,
                native.call_data(self.adapter.contract, "deposit", [usdc, btc]),
                self.adapter.info["escrow"],
            )
        rows = self.adapter.deposits(1)
        self.assertEqual(
            [(x["owner"].lower(), x["index"], x["usdc"], x["btc"]) for x in rows],
            [(self.alice.address.lower(), 2, 100_000_000, 0), (self.bob.address.lower(), 3, 0, 200_000)],
        )
        self.assertTrue(all(row["txHash"] and row["block"] and row["blockHash"] for row in rows))
        state = self.adapter.state(self.alice.address)
        self.assertEqual(state["settled"], {"usdc": 0, "btc": 0})
        self.assertEqual(state["claimable"], {"usdc": 0, "btc": 0, "claims": []})
        self.assertEqual(state["depositCount"], 3)


if __name__ == "__main__":
    unittest.main()
