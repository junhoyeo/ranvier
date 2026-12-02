"""Pytest fixtures shared by the Ranvier test suite."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402

from ranvier import ContentAddressedArchive, Ed25519Hotkey, InProcessWorker  # noqa: E402

TEST_SEED = "11" * 32


@pytest.fixture()
def archive(tmp_path: Path) -> ContentAddressedArchive:
    return ContentAddressedArchive(tmp_path / "archive")


@pytest.fixture()
def hotkey() -> Ed25519Hotkey:
    return Ed25519Hotkey.from_seed_hex(TEST_SEED)


@pytest.fixture()
def worker() -> InProcessWorker:
    return InProcessWorker()
