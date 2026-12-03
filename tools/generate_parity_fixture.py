"""Verify pinned parity fixtures against every Python reference execution mode.

Use --write only for an intentional fixture update; review the resulting diff.
The Rust node CLI replays the same snapshots, manifests, receipts and final states.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from ranvier.models import (  # noqa: E402
    BlockContext,
    GasParameters,
    InputManifest,
    PolicyModuleDescriptor,
    Transaction,
    VmDescriptor,
    canonical_json,
)
from ranvier.state import ExecutionOutcome, ReferenceExecutor, snapshot_state, state_root  # noqa: E402


def build_state() -> dict:
    return {
        "accounts": {
            "alice": {"balance": 1_000},
            "bob": {"balance": 500},
            "carol": {"balance": 0},
            "vault:alice": {"balance": 400},
            "agent:00": {"balance": 10},
            "agent:01": {"balance": 10},
        },
        "capabilities": {
            "cap:1": {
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
            },
            "cap:expired": {
                "vault": "vault:alice",
                "owner": "alice",
                "agent": "agent:01",
                "budget_total": 1_000,
                "budget_spent": 0,
                "expires_at": 100,
                "nonce_min": 0,
                "nonce_max": 10,
                "allowed_recipients": ["bob"],
                "revoked": False,
                "nonces": [],
            },
        },
        "objects": {"obj:1": {"value": 5}},
        "sequences": {
            "alice": 0,
            "bob": 0,
            "carol": 0,
            "vault:alice": 0,
            "agent:00": 0,
            "agent:01": 0,
        },
    }


def payment_case() -> tuple[dict, InputManifest]:
    state = snapshot_state(build_state())
    payloads = [
        ("alice", 0, {"kind": "transfer", "to": "bob", "amount": 100}),
        ("bob", 0, {"kind": "transfer", "to": "carol", "amount": 50}),
        (
            "agent:00",
            0,
            {
                "kind": "vault_pay",
                "capability": "cap:1",
                "nonce": 0,
                "to": "bob",
                "amount": 120,
                "statement": "api usage for batch 1",
            },
        ),
        (
            "agent:00",
            1,
            {"kind": "vault_pay", "capability": "cap:1", "nonce": 1, "to": "carol", "amount": 10},
        ),
        ("agent:00", 1, {"kind": "hot_update", "object": "obj:1", "delta": -2}),
        ("agent:01", 0, {"kind": "read", "key": "accounts/bob/balance"}),
        ("agent:01", 1, {"kind": "vault_pay", "capability": "cap:expired", "nonce": 0, "to": "bob", "amount": 5}),
    ]
    return state, build_manifest(state, payloads, max_gas_per_tx=200_000)


def build_manifest(state: dict, payloads: list, max_gas_per_tx: int) -> InputManifest:
    transactions = tuple(
        Transaction(index=index, sender=sender, sequence_number=sequence, payload=payload)
        for index, (sender, sequence, payload) in enumerate(payloads)
    )
    return InputManifest(
        network_domain="ranvier-testnet",
        epoch=0,
        round=0,
        parent_state_root=state_root(state),
        gas_parameters=GasParameters(max_gas_per_tx=max_gas_per_tx, gas_unit_price=100),
        vm=VmDescriptor(name="ranvier-reference", version="0.1.0"),
        policy_module=PolicyModuleDescriptor(address="0xranvier", module="payment_vault", version=1),
        block_context=BlockContext(height=1, hash="ab" * 32, timestamp_secs=1_000),
        transactions=transactions,
    )


def gas_and_contention_case() -> tuple[dict, InputManifest]:
    state = snapshot_state({
        "accounts": {"alice": {"balance": 10}, "bob": {"balance": 0}},
        "sequences": {"alice": 0, "bob": 0},
        "objects": {"counter": {"value": 5}},
    })
    update = {"kind": "hot_update", "object": "counter", "delta": 1}
    payloads = [
        ("alice", 0, {"kind": "transfer", "to": "bob", "amount": 3}),  # over the cap
        ("alice", 0, update),  # at the cap; aborted transfer did not advance the sequence
        ("bob", 0, update),  # same object, independent sender
        ("alice", 0, update),  # stale sequence: discard with zero gas
        ("bob", 1, {"kind": "read", "key": "objects/counter"}),
    ]
    return state, build_manifest(state, payloads, max_gas_per_tx=73)


def fixture_data(state: dict, manifest: InputManifest, outcome: ExecutionOutcome) -> dict:
    return {
        "description": "Cross language parity fixture generated by tools/generate_parity_fixture.py",
        "state": state,
        "manifest": manifest.to_dict(),
        "expected": {
            "manifest_digest": manifest.digest,
            "receipt_digest": outcome.receipt.digest,
            "final_state_root": outcome.receipt.final_state_root,
            "total_gas_used": outcome.receipt.total_gas_used,
            "statuses": [result.status for result in outcome.receipt.transactions],
            "abort_codes": [result.abort_code for result in outcome.receipt.transactions],
        },
        "receipt": outcome.receipt.to_dict(),
    }


def check_case(path: Path, state: dict, manifest: InputManifest, node: Path) -> None:
    expected = canonical_json(json.loads(path.read_bytes()))
    with TemporaryDirectory() as directory:
        parent = Path(directory) / "parent.json"
        batch = Path(directory) / "manifest.json"
        parent.write_bytes(canonical_json(state))
        batch.write_bytes(canonical_json(manifest.to_dict()))
        for mode in ("sequential_only", "parallel_only", "both_comparison"):
            for run in (1, 2):
                label = f"{path.name}: {mode} run {run}"
                outcome = ReferenceExecutor().execute(manifest, state, mode=mode)
                if state_root(outcome.final_state) != outcome.receipt.final_state_root:
                    raise SystemExit(f"{label}: final state differs from the receipt commitment")
                if canonical_json(fixture_data(state, manifest, outcome)) != expected:
                    raise SystemExit(f"{label}: Python differs from the checked-in fixture")
                reference = canonical_json({
                    "backend": "Reference", "mode": mode,
                    "receipt": outcome.receipt.to_dict(), "final_state": outcome.final_state,
                }) + b"\n"
                command = [node, "execute", "--backend=reference", "--mode", mode,
                           "--state", parent, "--input", batch]
                actual = subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout
                if actual != reference:
                    raise SystemExit(f"{label}: Rust CLI output differs from canonical Python bytes")
    print(f"{path.name}: {len(manifest.transactions)} transactions matched in all 3 modes, twice")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", type=Path, default=ROOT / "target/debug/ranvier-node",
                        help="path to the built ranvier-node binary")
    parser.add_argument("--write", action="store_true", help="replace the checked-in expected results")
    args = parser.parse_args()
    cases = {
        "parity_batch.json": payment_case(),
        "parity_gas_contention.json": gas_and_contention_case(),
    }
    if not cases:
        raise SystemExit("empty parity corpus")
    fixtures = ROOT / "fixtures"
    existing = {path.name for path in fixtures.glob("parity_*.json")}
    if existing - cases.keys():
        raise SystemExit(f"parity fixtures without a replay case: {sorted(existing - cases.keys())}")
    for name, (state, manifest) in cases.items():
        if not manifest.transactions:
            raise SystemExit(f"{name}: empty parity batch")
        path = fixtures / name
        if args.write:
            outcome = ReferenceExecutor().execute(manifest, state)
            fixture = fixture_data(state, manifest, outcome)
            path.write_text(json.dumps(fixture, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(f"wrote {path}")
        check_case(path, state, manifest, args.node.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
