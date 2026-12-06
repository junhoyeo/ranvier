# SPDX-License-Identifier: AGPL-3.0-or-later
import importlib.util
import os
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("supervisor", Path(__file__).with_name("supervise.py"))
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


if __name__ == "__main__":
    unittest.main()
