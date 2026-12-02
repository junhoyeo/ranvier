"""Shared fixtures and builders for the Ranvier test suite."""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402

from ranvier import (  # noqa: E402
    ContentAddressedArchive,
    Coordinator,
    Ed25519Hotkey,
    InProcessWorker,
    state_root,
)
from ranvier.state import empty_state  # noqa: E402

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


def base_state() -> dict:
    """Small readable state used by most unit tests."""

    state = empty_state()
    state["accounts"]["alice"] = {"balance": 1_000}
    state["accounts"]["bob"] = {"balance": 500}
    state["accounts"]["carol"] = {"balance": 0}
    state["accounts"]["vault:alice"] = {"balance": 400}
    state["accounts"]["agent:00"] = {"balance": 10}
    state["accounts"]["agent:01"] = {"balance": 10}
    for address in list(state["accounts"]):
        state["sequences"][address] = 0
    state["capabilities"]["cap:1"] = {
        "vault": "vault:alice",
        "owner": "alice",
        "agent": "agent:00",
        "budget_total": 300,
        "budget_spent": 0,
        "expires_at": 2_000,
        "nonce_min": 0,
        "nonce_max": 100,
        "allowed_recipients": ["bob"],
        "revoked": False,
        "nonces": [],
    }
    state["objects"]["obj:1"] = {"value": 5}
    return state


def transfer(sender: str, to: str, amount: int, sequence: int = 0) -> dict:
    return {
        "sender": sender,
        "sequence_number": sequence,
        "payload": {"kind": "transfer", "to": to, "amount": amount},
    }


def vault_pay(
    sender: str,
    capability: str,
    nonce: int,
    to: str,
    amount: int,
    sequence: int = 0,
    statement: str = "",
) -> dict:
    return {
        "sender": sender,
        "sequence_number": sequence,
        "payload": {
            "kind": "vault_pay",
            "capability": capability,
            "nonce": nonce,
            "to": to,
            "amount": amount,
            "statement": statement,
        },
    }


def chain(archive: ContentAddressedArchive, state: dict | None = None) -> Coordinator:
    coordinator = Coordinator(archive, InProcessWorker())
    coordinator.initialize(state or base_state())
    return coordinator


def compile_batch(
    coordinator: Coordinator,
    transactions: list[dict],
    *,
    height: int = 1,
    timestamp: int = 1_000,
    round_number: int = 0,
):
    return coordinator.compile_manifest(
        transactions,
        height=height,
        block_hash="ab" * 32,
        timestamp_secs=timestamp,
        round=round_number,
    )


def parent_root(state: dict) -> str:
    return state_root(state)
