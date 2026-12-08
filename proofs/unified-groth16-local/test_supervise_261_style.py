# SPDX-License-Identifier: AGPL-3.0-or-later
import importlib.util
import os
import hashlib
import tempfile
import unittest
from unittest.mock import patch, call
from pathlib import Path

spec = importlib.util.spec_from_file_location("supervisor", Path(__file__).with_name("supervise_261_style.py"))
supervisor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(supervisor)


class SupervisorEnvironmentTest(unittest.TestCase):
    def test_proof_environment(self):
        env = supervisor.proof_env(Path("/private/attempt"))
        self.assertEqual(env["HOME"], os.environ["HOME"])
        self.assertEqual(env["TMPDIR"], "/private/attempt/tmp")
        for key in ("CORE", "SPLICING", "PREPARE_REDUCE", "RECURSION_EXECUTOR", "RECURSION_PROVER", "SETUP", "DEFERRED"):
            self.assertEqual(env["SP1_WORKER_NUM_" + key + "_WORKERS"], "1")
            self.assertEqual(env["SP1_WORKER_" + key + "_BUFFER_SIZE"], "1")
        for key in ("SP1_WORKER_NUMBER_OF_GAS_EXECUTORS", "SP1_WORKER_GAS_EXECUTOR_BUFFER_SIZE", "SP1_WORKER_NUMBER_OF_SEND_SPLICE_WORKERS_PER_SPLICE", "SP1_WORKER_SEND_SPLICE_INPUT_BUFFER_SIZE_PER_SPLICE"):
            self.assertEqual(env[key], "1")
        self.assertEqual(env["SP1_WORKER_GLOBAL_MEMORY_BUFFER_SIZE"], "2")
        self.assertEqual((env["RAYON_NUM_THREADS"], env["TOKIO_WORKER_THREADS"], env["GOMAXPROCS"]), ("4", "4", "4"))
        self.assertEqual((env["GOPROXY"], env["GOSUMDB"]), ("off", "off"))
        self.assertNotIn("SP1_WORKER_MAX_REDUCE_ARITY", env)
        self.assertNotIn("SP1_WORKER_MAX_COMPOSE_ARITY", env)


class ProcessTreeTest(unittest.TestCase):
    def test_descendants(self):
        rows = [[10, 1, 5], [11, 10, 7], [12, 11, 9], [14, 1, 13]]
        self.assertEqual(supervisor.process_tree(rows, 10), {10, 11, 12})

    def test_kills_observed_set_and_group(self):
        with patch.object(supervisor.os, "kill") as kill, patch.object(supervisor.os, "killpg") as killpg:
            supervisor.kill_tree(10, {10, 11})
        kill.assert_has_calls([call(10, supervisor.signal.SIGKILL), call(11, supervisor.signal.SIGKILL)], any_order=True)
        self.assertEqual(kill.call_count, 2)
        killpg.assert_called_once_with(10, supervisor.signal.SIGKILL)


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / "input"
        self.source.write_bytes(b"verified")
        self.pin = {"path": str(self.source), "size": 8, "sha256": hashlib.sha256(b"verified").hexdigest()}

    def test_verified_snapshot_and_exclusive_output(self):
        target = self.root / "snapshot"
        supervisor.snapshot(self.pin, target)
        self.assertEqual(target.read_bytes(), b"verified")
        with self.assertRaises(FileExistsError):
            supervisor.snapshot(self.pin, target)

    def test_bad_digest_rejected(self):
        with self.assertRaises(ValueError):
            supervisor.snapshot({**self.pin, "sha256": "0" * 64}, self.root / "snapshot")

    def test_oversize_rejected(self):
        with self.assertRaises(ValueError):
            supervisor.snapshot({**self.pin, "size": 7}, self.root / "snapshot")

    def test_source_symlink_rejected(self):
        link = self.root / "link"
        link.symlink_to(self.source)
        with self.assertRaises(OSError):
            supervisor.snapshot({**self.pin, "path": str(link)}, self.root / "snapshot")


class UnifiedCommandTest(unittest.TestCase):
    def test_command_uses_exact_three_records_and_network_sandbox(self):
        root = Path("/private/attempt")
        command = supervisor.proof_command(root)
        self.assertEqual(command[:5], ["/usr/bin/caffeinate", "-i", "/usr/bin/sandbox-exec",
            "-p", "(version 1)(allow default)(deny network*)"])
        self.assertEqual(command[5:], [str(root / name) for name in
            ("binary", "elf", "expected", "proof", "witness", "envelope", "context")])
        self.assertEqual(supervisor.LIMIT, 53_687_091_200)
        self.assertEqual(supervisor.ELF_SHA, "43989f4c072149ee9bc26b06c301f1a838f39a3ac7555161b63f05e6163eb43c")
        self.assertEqual(supervisor.BINARY_SHA, "54d3e53350342fa10a74ac4000fdc08030a7f9cb074956511f20a365e444755a")

    def test_wrong_config_fails_without_spawning_or_creating_attempt(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "config.json"
            cfg.write_text(json.dumps({"memory_limit":supervisor.LIMIT - 1}))
            attempt = root / "attempt"
            with patch.object(supervisor.sys, "argv", ["supervisor", str(cfg), str(attempt)]), \
                    patch.object(supervisor.subprocess, "Popen") as popen:
                with self.assertRaises(ValueError): supervisor.main()
                popen.assert_not_called()
            self.assertFalse(attempt.exists())

    def test_rejects_wrong_frozen_guest_even_with_matching_cfg_digest(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); cfg = root / "config.json"
            pins = {name:{"sha256":"00"*32,"size":1} for name in
                ("binary","elf","expected","witness","envelope","context")}
            cfg.write_text(json.dumps({"memory_limit":supervisor.LIMIT,"vkey":supervisor.VKEY,"pins":pins}))
            with patch.object(supervisor.sys, "argv", ["supervisor", str(cfg), str(root/"attempt")]), \
                    patch.object(supervisor.subprocess, "Popen") as popen:
                with self.assertRaisesRegex(ValueError,"wrong frozen ELF"): supervisor.main()
                popen.assert_not_called()
            self.assertFalse((root/"attempt").exists())


class SyntheticSupervisorTest(unittest.TestCase):
    def setUp(self):
        import json
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.inputs = self.root / "inputs"; self.inputs.mkdir()
        self.attempt = self.root / "attempt"
        self.home = self.root / "home"
        self.circuit_dir = self.home / ".sp1/circuits/groth16/v6.1.0"
        self.circuit_dir.mkdir(parents=True)
        bodies = {"binary":b"fake executable", "elf":b"fake elf", "expected":b"e"*873,
            "witness":b"synthetic witness", "envelope":b"synthetic envelope", "context":b"synthetic context"}
        self.pins = {}
        for name, data in bodies.items():
            path = self.inputs/name; path.write_bytes(data)
            self.pins[name] = {"path":str(path),"size":len(data),"sha256":hashlib.sha256(data).hexdigest()}
        self.circuits = {}
        for name, data in ((".complete", b""), ("groth16_vk.bin", b"vk"),
                           ("groth16_circuit.bin", b"circuit"), ("groth16_pk.bin", b"key")):
            (self.circuit_dir/name).write_bytes(data)
            self.circuits[name] = {"size":len(data),"sha256":hashlib.sha256(data).hexdigest()}
        self.cfg = {"memory_limit":supervisor.LIMIT, "vkey":supervisor.VKEY,
            "pins":self.pins, "circuits":self.circuits}
        self.config = self.root/"config.json"; self.config.write_text(json.dumps(self.cfg))
        patches = [patch.object(supervisor,"ELF_SHA",self.pins["elf"]["sha256"]),
            patch.object(supervisor,"BINARY_SHA",self.pins["binary"]["sha256"]),
            patch.object(supervisor,"CIRCUIT_VK_SHA",self.circuits["groth16_vk.bin"]["sha256"]),
            patch.dict(os.environ,{"HOME":str(self.home)}),
            patch.object(supervisor.sys,"argv",["supervisor",str(self.config),str(self.attempt)])]
        for item in patches: item.start(); self.addCleanup(item.stop)

    def test_rejects_changed_circuit_before_process_launch(self):
        (self.circuit_dir/"groth16_circuit.bin").write_bytes(b"altered")
        with patch.object(supervisor.subprocess,"Popen") as popen:
            with self.assertRaises(ValueError): supervisor.main()
            popen.assert_not_called()
        self.assertEqual(self.attempt.stat().st_mode & 0o777,0o700)

    def test_fake_child_checks_snapshot_order_and_private_permissions(self):
        from unittest.mock import MagicMock
        captured = []
        def fake_child(cmd, **kwargs):
            captured.append(cmd)
            for name in ("binary","elf","expected","witness","envelope","context"):
                target = self.attempt/name
                self.assertEqual(target.read_bytes(), (self.inputs/name).read_bytes())
                self.assertEqual(target.stat().st_mode & 0o777, 0o500 if name == "binary" else 0o400)
            (self.attempt/"proof").write_bytes(b"synthetic")
            (self.attempt/"proof.solidity").write_bytes(b"synthetic")
            fake = MagicMock(); fake.pid=999999; fake.returncode=0; fake.poll.return_value=0
            return fake
        with patch.object(supervisor.subprocess,"Popen",side_effect=fake_child), \
             patch.object(supervisor.ctypes,"CDLL",return_value=MagicMock()), \
             patch.object(supervisor.signal,"signal"), patch.object(supervisor.signal,"pthread_sigmask"), \
             patch.object(supervisor,"kill_tree"):
            self.assertEqual(supervisor.main(),0)
        self.assertEqual(captured[0],supervisor.proof_command(self.attempt))
        self.assertEqual((self.attempt/"receipt.json").stat().st_mode & 0o777,0o600)
        with self.assertRaises(FileExistsError): supervisor.main()


if __name__ == "__main__":
    unittest.main()
