# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression tests for the local-only RVNM worker/validator handoff."""

import importlib.util
import json
import os
import sys
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

if importlib.util.find_spec("eth_account") is None:
    raise unittest.SkipTest("run with uv --with eth-account==0.13.7")

ROOT = Path(__file__).resolve().parents[2]
JOBS = ROOT / "tools/autopilot/native_jobs.py"
FRAMES = Path(os.environ.get("RANVIER_NATIVE_RVNM_FRAMES", ROOT / "target/native-frames"))
RUNNER = Path(
    os.environ.get(
        "RANVIER_NATIVE_BINARY", ROOT / "crates/ranvier-aptos-executor/target/debug/examples/autopilot"
    )
)
from eth_account import Account  # noqa: E402

WORKER = Account.create()


@unittest.skipUnless(
    FRAMES.is_dir() and RUNNER.is_file(), "requires an RVNM frame fixture and native replay binary"
)
class NativeJobsTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="ranvier-native-jobs-"))
        self.jobs = self.root / "jobs"

    def tearDown(self):
        shutil.rmtree(self.root)

    def invoke(self, *args, ok=True):
        command = [sys.executable, str(JOBS), *map(str, args)]
        result = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            input=WORKER.key.hex() if args[0] == "execute" else "",
        )
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        return json.loads(result.stdout)

    def test_actual_replay_is_signed_validated_once_and_late_or_duplicate_has_zero_weight(self):
        job = self.invoke("export", "--jobs", self.jobs, "--input", FRAMES, "--deadline", 200, "--now", 100)
        worker = self.invoke(
            "lease",
            "--jobs",
            self.jobs,
            "--job",
            job["id"],
            "--worker",
            WORKER.address,
            "--until",
            150,
            "--now",
            100,
        )
        self.assertEqual(worker["job"], job["id"])
        executed = self.invoke(
            "execute", "--jobs", self.jobs, "--job", job["id"], "--binary", RUNNER, "--now", 110
        )
        accepted = self.invoke(
            "validate",
            "--jobs",
            self.jobs,
            "--job",
            job["id"],
            "--result",
            executed["result"],
            "--binary",
            RUNNER,
            "--now",
            120,
        )
        self.assertEqual((accepted["accepted"], accepted["weight"]), (True, 1))
        duplicate = self.invoke(
            "validate",
            "--jobs",
            self.jobs,
            "--job",
            job["id"],
            "--result",
            executed["result"],
            "--binary",
            RUNNER,
            "--now",
            121,
        )
        self.assertEqual((duplicate["accepted"], duplicate["weight"]), (False, 0))

    def test_tampered_or_late_result_has_zero_weight(self):
        job = self.invoke("export", "--jobs", self.jobs, "--input", FRAMES, "--deadline", 200, "--now", 100)
        self.invoke(
            "lease",
            "--jobs",
            self.jobs,
            "--job",
            job["id"],
            "--worker",
            WORKER.address,
            "--until",
            150,
            "--now",
            100,
        )
        executed = self.invoke(
            "execute", "--jobs", self.jobs, "--job", job["id"], "--binary", RUNNER, "--now", 110
        )
        path = Path(executed["result"])
        value = json.loads(path.read_text())
        value["statement"]["result"]["count"] += 1
        path.write_text(json.dumps(value))
        rejected = self.invoke(
            "validate",
            "--jobs",
            self.jobs,
            "--job",
            job["id"],
            "--result",
            path,
            "--binary",
            RUNNER,
            "--now",
            120,
        )
        self.assertEqual((rejected["accepted"], rejected["weight"]), (False, 0))

        late_job = self.invoke(
            "export", "--jobs", self.jobs, "--input", FRAMES, "--deadline", 115, "--now", 100
        )
        self.invoke(
            "lease",
            "--jobs",
            self.jobs,
            "--job",
            late_job["id"],
            "--worker",
            WORKER.address,
            "--until",
            114,
            "--now",
            100,
        )
        late = self.invoke(
            "execute", "--jobs", self.jobs, "--job", late_job["id"], "--binary", RUNNER, "--now", 110
        )
        late_result = self.invoke(
            "validate",
            "--jobs",
            self.jobs,
            "--job",
            late_job["id"],
            "--result",
            late["result"],
            "--binary",
            RUNNER,
            "--now",
            115,
        )
        self.assertEqual((late_result["accepted"], late_result["weight"]), (False, 0))

        # Export stores hashes, never trusting a mutable directory path later.
        copied = self.root / "replaced-input"
        shutil.copytree(FRAMES, copied)
        replaced_job = self.invoke(
            "export", "--jobs", self.jobs, "--input", copied, "--deadline", 200, "--now", 100
        )
        frame = copied / "expected.bin"
        contents = bytearray(frame.read_bytes())
        contents[-1] ^= 1
        frame.write_bytes(contents)
        # A syntactically signed result is not needed: input replacement is
        # rejected before execution or acceptance.
        result = self.invoke(
            "validate",
            "--jobs",
            self.jobs,
            "--job",
            replaced_job["id"],
            "--result",
            path,
            "--binary",
            RUNNER,
            "--now",
            120,
        )
        self.assertEqual((result["accepted"], result["weight"]), (False, 0))


if __name__ == "__main__":
    unittest.main()
