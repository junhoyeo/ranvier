# SPDX-License-Identifier: AGPL-3.0-or-later
import importlib.util
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

if importlib.util.find_spec("eth_abi") is None:
    raise unittest.SkipTest("use uv")
ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / f"tools/autopilot/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


escrow, recovery = load("native_escrow"), load("native_recovery")


class RecoveryDrill(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="ranvier-recovery-"))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.node = subprocess.Popen(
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
                escrow._rpc(self.rpc, "eth_chainId")
                break
            except Exception:
                time.sleep(0.1)
        self.maker = escrow.Account.from_key(escrow.ANVIL_DEFAULT_KEY)
        self.alice = escrow.Account.create("recovery-owner")
        escrow._rpc(self.rpc, "anvil_setBalance", self.alice.address, hex(10**20))
        self.info = escrow.deploy(
            self.root,
            rpc=self.rpc,
            chain=None,
            instance="0x" + "aa" * 32,
            genesis_root="0x" + "bb" * 32,
            genesis_version=0,
            program_key="0x" + "cc" * 32,
            maker=self.maker.address,
            owners=[self.alice.address],
            seed_usdc=400_000_000,
            seed_btc=800_000,
        )
        self.contract, self.token = (
            escrow._artifact("NativeStrategy"),
            escrow._artifact("NativeStrategyTestToken"),
        )

    def tearDown(self):
        self.node.terminate()
        self.node.wait(timeout=10)
        shutil.rmtree(self.root)

    def send(self, account, payload, target):
        nonce = int(escrow._rpc(self.rpc, "eth_getTransactionCount", account.address, "pending"), 16)
        gas = int(
            escrow._rpc(
                self.rpc,
                "eth_estimateGas",
                {"from": account.address, "to": target, "data": "0x" + payload.hex()},
            ),
            16,
        )
        tx = account.sign_transaction(
            {
                "chainId": 31337,
                "nonce": nonce,
                "gas": gas + 20000,
                "gasPrice": int(escrow._rpc(self.rpc, "eth_gasPrice"), 16),
                "to": escrow.to_checksum_address(target),
                "data": payload,
            }
        )
        h = escrow._rpc(self.rpc, "eth_sendRawTransaction", "0x" + tx.raw_transaction.hex())
        for _ in range(100):
            receipt = escrow._rpc(self.rpc, "eth_getTransactionReceipt", h)
            if receipt:
                self.assertEqual(int(receipt["status"], 16), 1)
                return receipt
            time.sleep(0.1)
        self.fail("Missing Anvil receipt")

    def test_operator_absence_freezes_and_refunds_both_assets_exactly_once(self):
        for token, amount in ((self.info["usdcToken"], 100_000_000), (self.info["btcToken"], 200_000)):
            self.send(
                self.alice, escrow.call_data(self.token, "approve", [self.info["escrow"], amount]), token
            )
        before = [
            escrow._rpc(
                self.rpc,
                "eth_call",
                {
                    "to": t,
                    "data": "0x" + escrow.call_data(self.token, "balanceOf", [self.alice.address]).hex(),
                },
                "latest",
            )
            for t in (self.info["usdcToken"], self.info["btcToken"])
        ]
        self.send(
            self.alice,
            escrow.call_data(self.contract, "deposit", [100_000_000, 200_000]),
            self.info["escrow"],
        )
        self.send(self.alice, escrow.call_data(self.contract, "requestRecovery", []), self.info["escrow"])
        escrow._rpc(self.rpc, "evm_increaseTime", 3 * 24 * 60 * 60)
        escrow._rpc(self.rpc, "evm_mine")
        self.send(self.alice, escrow.call_data(self.contract, "freeze", []), self.info["escrow"])
        manifest = recovery.manifest(rpc=self.rpc, escrow=self.info["escrow"], instance=self.info["instance"])
        self.assertTrue(manifest["frozen"])
        self.assertEqual(manifest["custody"], manifest["liabilities"])
        self.assertEqual(manifest["surplus"], dict(usdc=0, btc=0))
        refund = next(item for item in manifest["refunds"] if item["depositId"] == 2)
        self.assertEqual(refund["recipient"].lower(), self.alice.address.lower())
        self.send(self.alice, escrow.call_data(self.contract, "refundUnconsumed", [2]), self.info["escrow"])
        with self.assertRaises(ValueError):
            self.send(
                self.alice, escrow.call_data(self.contract, "refundUnconsumed", [2]), self.info["escrow"]
            )
        after = [
            escrow._rpc(
                self.rpc,
                "eth_call",
                {
                    "to": t,
                    "data": "0x" + escrow.call_data(self.token, "balanceOf", [self.alice.address]).hex(),
                },
                "latest",
            )
            for t in (self.info["usdcToken"], self.info["btcToken"])
        ]
        self.assertEqual(after, before)
        final = recovery.manifest(rpc=self.rpc, escrow=self.info["escrow"], instance=self.info["instance"])
        self.assertEqual([item["depositId"] for item in final["refunds"]], [1])
        self.assertEqual(final["custody"], final["liabilities"])


if __name__ == "__main__":
    unittest.main()
