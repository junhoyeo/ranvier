# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit-level supervision checks; an explicit manual command exercises real built artifacts."""

import socket
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path

import stack


class StackTest(unittest.TestCase):
    def test_refuses_occupied_port(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        try:
            with self.assertRaisesRegex(RuntimeError, "already in use"):
                stack.free_port(listener.getsockname()[1])
        finally:
            listener.close()

    def test_stop_only_terminates_given_processes(self):
        process = subprocess.Popen(["sleep", "30"], start_new_session=True)
        try:
            stack.stop([process], worker=process, timeout=1)
            self.assertIsNotNone(process.poll())
        finally:
            if process.poll() is None:
                process.kill()

    def test_stop_interrupts_worker_process_group_before_other_children(self):
        worker = subprocess.Popen(["sleep", "30"], start_new_session=True)
        server = subprocess.Popen(["sleep", "30"])
        try:
            with patch.object(stack.os, "killpg", wraps=stack.os.killpg) as killpg:
                stack.stop([server, worker], worker=worker, timeout=1)
            killpg.assert_called_once_with(worker.pid, stack.signal.SIGINT)
            self.assertIsNotNone(worker.poll())
            self.assertIsNotNone(server.poll())
        finally:
            for process in (worker, server):
                if process.poll() is None:
                    process.kill()

    def test_readiness_rejects_early_exit(self):
        process = subprocess.Popen(["true"])
        process.wait()
        with self.assertRaisesRegex(RuntimeError, "exited before"):
            stack.wait_ready(process, lambda: False, "test", timeout=0.01)

    def test_managed_run_stops_children_after_start_failure(self):
        args = SimpleNamespace(
            pair_origin=None,
            pair_file=None,
            paired_only=False,
            api_port=39113,
            rpc_port=39114,
            data=Path("/tmp/ranvier-stack-test"),
            origin=None,
            execution=False,
            binary=None,
            packages=None,
            runner=None,
            elf=None,
        )
        child = subprocess.Popen(["sleep", "30"])
        with (
            patch.object(stack, "free_port"),
            patch.object(stack, "commands", return_value=([], [], [])),
            patch.object(stack.subprocess, "Popen", return_value=child),
            patch.object(stack, "wait_ready", side_effect=RuntimeError("not ready")),
        ):
            with self.assertRaisesRegex(RuntimeError, "not ready"):
                stack.run(args)
        self.assertIsNotNone(child.poll())

    def test_worker_defaults_are_delegated_to_policy_cli(self):
        args = SimpleNamespace(
            rpc_port=39114,
            data=Path("/tmp/ranvier-stack-test"),
            api_port=39113,
            origin=None,
            pair_origin=None,
            pair_file=None,
            paired_only=False,
            binary=Path("native"),
            packages=Path("packages"),
            runner=None,
            elf=None,
            execution=True,
            reserve=False,
            wallet_origin=None,
        )
        with patch.object(stack.shutil, "which", return_value="anvil"):
            _, _, worker = stack.commands(args)
        self.assertIn("--execution", worker)
        self.assertNotIn("--runner", worker)
        self.assertNotIn("--elf", worker)


if __name__ == "__main__":
    unittest.main()
