# SPDX-License-Identifier: AGPL-3.0-or-later
"""Replay a real signed Move grant after an interruption on a disposable loopback chain."""

import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import unittest

from engine import Engine, Invalid
from policy import ARTIFACTS, run
from proof_worker import atomic_json
from reserve import Reserve
from stack import rpc_ready, stop, wait_ready
from test_engine import signed
from verify import KEYS


@unittest.skipUnless(
    shutil.which("anvil")
    and shutil.which("cast")
    and (ARTIFACTS / "AutopilotMandatedExecution.sol/AutopilotMandatedExecution.json").is_file(),
    "Build the reserve contracts and install Foundry for the wallet recovery test",
)
class GrantRecovery(unittest.TestCase):
    def test_mined_grant_recovered_without_resending(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        process = subprocess.Popen(
            [
                "anvil",
                "--silent",
                "--no-cors",
                "--host",
                "127.0.0.1",
                "--chain-id",
                "31337",
                "--port",
                str(port),
            ]
        )
        self.addCleanup(stop, [process])
        wait_ready(process, lambda: rpc_ready(port), "Grant test Anvil")
        rpc = f"http://127.0.0.1:{port}"

        def height():
            return run("cast", "block-number", "--rpc-url", rpc)

        with tempfile.TemporaryDirectory() as folder:
            data = Path(folder)
            reserve = Reserve(data, rpc, key=KEYS["execution"])
            api = Engine(data, reserve=reserve)
            self.addCleanup(api.conn.close)
            result = api.post("mandates", signed(api), "grant-interruption-test")
            state = api._head()
            journal = data / "authorizations/1.json"
            original = json.loads(journal.read_text())
            block = height()
            self.assertEqual(original["txHash"], result["reserve"]["authorization"]["txHash"])
            interrupted = dict(original, status="submitting")
            del interrupted["txHash"]
            atomic_json(journal, interrupted)
            restored = reserve.state(state, provision=True)
            self.assertEqual(restored["authorization"], result["reserve"]["authorization"])
            self.assertEqual(json.loads(journal.read_text()), original)
            self.assertEqual(height(), block)

            journal.unlink()
            reserve.state(state, provision=True)
            self.assertEqual(json.loads(journal.read_text()), original)
            self.assertEqual(height(), block)

            wrong = dict(interrupted, digest="0x" + "44" * 32)
            atomic_json(journal, wrong)
            with self.assertRaisesRegex(Invalid, "previous mandate delivery"):
                reserve.state(state, provision=True)
            self.assertEqual(json.loads(journal.read_text()), wrong)
            self.assertEqual(height(), block)
