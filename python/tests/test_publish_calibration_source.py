# SPDX-License-Identifier: AGPL-3.0-or-later
"""Source-level checks of tools/generate_publish_calibration.py (#306).

These run only the stdlib generator through its command line. No compiler,
inspector, verifier, VM or guest is involved, and nothing here measures cost or
qualifies a limit. The pinned digests are the SHA-256 of the files written by the
generator archived at 1c1e7ad0 (#268) for the same arguments; the current
generator differs from that version only by two extra argument rejections.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

import pytest

GENERATOR = Path(__file__).resolve().parents[2] / "tools" / "generate_publish_calibration.py"
FILES = ("Move.toml", "sources/fixture.move")

MANIFEST_SHA256 = "b67dec8b08dbd0087eb83ce926945363d44e360039c8a135616b42778c804b8e"
BASELINES = {
    "padded": (
        ["--address", "0x1234", "--functions", "3", "--padding-bytes", "4", "--linear-ops", "2"],
        "ed8ab20dd97444626da88b5b3f5ebaad7d26d31e353d06fd4d075b9382fc3fa8",
    ),
    "signature": (
        ["--address", "0x1234", "--functions", "3", "--signature-pattern", "distinct"],
        "2956d4bdc46484bf2eeb5afa8fc7ffcad5d6006192a2c694ecd318a90227c1f6",
    ),
}


def generate(output: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(GENERATOR), str(output), *args],
        capture_output=True,
        text=True,
    )


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize("name", sorted(BASELINES))
def test_output_bytes_match_the_archived_generator(tmp_path, name):
    args, source_digest = BASELINES[name]
    package = tmp_path / "package"
    done = generate(package, *args)
    assert done.returncode == 0, done.stderr
    assert sha256(package / "Move.toml") == MANIFEST_SHA256
    assert sha256(package / "sources" / "fixture.move") == source_digest


def test_output_does_not_depend_on_the_destination_path(tmp_path):
    args, _ = BASELINES["padded"]
    first, second = tmp_path / "one", tmp_path / "nested" / "other-name"
    second.parent.mkdir()
    assert generate(first, *args).returncode == 0
    assert generate(second, *args).returncode == 0
    for relative in FILES:
        assert (first / relative).read_bytes() == (second / relative).read_bytes()


def test_existing_output_is_refused_and_left_unchanged(tmp_path):
    package = tmp_path / "package"
    package.mkdir()
    marker = package / "keep.txt"
    marker.write_bytes(b"unchanged")
    args, _ = BASELINES["padded"]
    done = generate(package, *args)
    assert done.returncode != 0
    assert sorted(p.name for p in package.iterdir()) == ["keep.txt"]
    assert marker.read_bytes() == b"unchanged"


@pytest.mark.parametrize(
    "args",
    [
        ["--functions", "2", "--void-first", "--padding-bytes", "4"],
        ["--functions", "1", "--void-first", "--linear-ops", "1"],
    ],
)
def test_rejected_option_combinations_create_no_package(tmp_path, args):
    package = tmp_path / "package"
    done = generate(package, "--address", "0x1234", *args)
    assert done.returncode != 0
    assert not package.exists()
