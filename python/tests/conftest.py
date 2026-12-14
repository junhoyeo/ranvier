"""Pytest fixtures shared by the Ranvier test suite."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402

from ranvier import ContentAddressedArchive, Ed25519Hotkey, InProcessWorker  # noqa: E402

TEST_SEED = "11" * 32


@pytest.fixture(scope="session")
def worker_binary() -> Path:
    build = subprocess.run(
        ["cargo", "build", "--locked", "--bin", "ranvier-worker", "--message-format=json-render-diagnostics"],
        cwd=Path(__file__).resolve().parents[2],
        check=True, stdout=subprocess.PIPE, text=True,
    )
    for line in build.stdout.splitlines():
        artifact = json.loads(line)
        if (artifact.get("reason") == "compiler-artifact" and artifact["target"]["name"] == "ranvier-worker"
                and artifact.get("executable")):
            return Path(artifact["executable"])
    pytest.fail("Cargo did not report the ranvier-worker executable")


@pytest.fixture()
def archive(tmp_path: Path) -> ContentAddressedArchive:
    return ContentAddressedArchive(tmp_path / "archive")


@pytest.fixture()
def hotkey() -> Ed25519Hotkey:
    return Ed25519Hotkey.from_seed_hex(TEST_SEED)


@pytest.fixture()
def worker() -> InProcessWorker:
    return InProcessWorker()
