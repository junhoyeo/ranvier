"""Reference execution semantics: transfers, vault policy, sequences, gas."""

from __future__ import annotations

import pytest

import dataclasses

from helpers import base_state, chain, compile_batch, transfer, vault_pay
from ranvier import ReferenceExecutor
from ranvier.models import (
    MAX_SAFE_INTEGER,
    ValidationError,
    STATUS_ABORT,
    STATUS_DISCARD,
    STATUS_SUCCESS,
    ExecutionDivergenceError,
    GasParameters,
    StateWrite,
)
from ranvier.state import ABORT_CODE, GAS_BASE, GAS_PER_EVENT, GAS_PER_READ, GAS_PER_WRITE, apply_writes, state_root


def execute(archive, transactions, state=None, mode="sequential_only", timestamp=1_000):
    state = state or base_state()
    coordinator = chain(archive, state)
    manifest = compile_batch(coordinator, transactions, timestamp=timestamp)
    executor = ReferenceExecutor()
    return executor.execute(manifest, state, mode=mode)


def test_transfer_updates_balances_and_sequence(archive) -> None:
    outcome = execute(archive, [transfer("alice", "bob", 100)])
    receipt = outcome.receipt
    assert receipt.transactions[0].status == STATUS_SUCCESS
    assert outcome.final_state["accounts"]["alice"]["balance"] == 900
    assert outcome.final_state["accounts"]["bob"]["balance"] == 600
    assert outcome.final_state["sequences"]["alice"] == 1
    assert receipt.transactions[0].events[0].type == "0x1::coin::TransferEvent"
    assert receipt.final_state_root == state_root(outcome.final_state)


@pytest.mark.parametrize("vault", [False, True], ids=["transfer", "vault_pay"])
@pytest.mark.parametrize("case", ["self", "self_unfunded", "at_limit", "overflow", "sequence_exhausted"])
def test_payment_balance_invariants(archive, vault, case) -> None:
    state = base_state()
    source = "vault:alice" if vault else "alice"
    sender = "agent:00" if vault else source
    recipient = source if case.startswith("self") else "bob"
    amount = 1
    sequence = MAX_SAFE_INTEGER if case == "sequence_exhausted" else 0
    state["sequences"][sender] = sequence
    state["accounts"][source]["balance"] = 0 if case == "self_unfunded" else MAX_SAFE_INTEGER
    if recipient != source:
        state["accounts"][recipient]["balance"] = MAX_SAFE_INTEGER if case == "overflow" else MAX_SAFE_INTEGER - amount
    state["capabilities"]["cap:1"]["allowed_recipients"] = [recipient]
    tx = (vault_pay(sender, "cap:1", 0, recipient, amount, sequence) if vault
          else transfer(sender, recipient, amount, sequence))
    outcome = execute(archive, [tx], state=state, mode="both_comparison")
    result, = outcome.receipt.transactions
    expected_failures = {
        "self_unfunded": (STATUS_ABORT, "INSUFFICIENT_FUNDS"),
        "overflow": (STATUS_ABORT, "BALANCE_OVERFLOW"),
        "sequence_exhausted": (STATUS_DISCARD, "SEQUENCE_EXHAUSTED"),
    }
    if case in expected_failures:
        status, code = expected_failures[case]
        assert (result.status, result.abort_code) == (status, ABORT_CODE[code])
        assert not result.writes and not result.events
        assert outcome.final_state == state
    else:
        assert result.status == STATUS_SUCCESS
        assert len({write.key for write in result.writes}) == len(result.writes)
        assert len(result.events) == 1
        accounts = outcome.final_state["accounts"]
        if source == recipient:
            assert accounts == state["accounts"]
        else:
            assert accounts[source]["balance"] == MAX_SAFE_INTEGER - amount
            assert accounts[recipient]["balance"] == MAX_SAFE_INTEGER
        assert outcome.final_state["sequences"][sender] == sequence + 1
        if vault:
            cap = outcome.final_state["capabilities"]["cap:1"]
            assert cap["budget_spent"] == amount and cap["nonces"] == [0]


def test_transfer_source_must_be_a_string(archive) -> None:
    tx = transfer("alice", "bob", 1)
    tx["payload"]["from"] = None
    state = base_state()
    outcome = execute(archive, [tx], state=state, mode="both_comparison")
    assert outcome.receipt.transactions[0].abort_code == ABORT_CODE["PAYLOAD_MALFORMED"]
    assert outcome.final_state == state


def test_snapshot_entry_ids_must_be_single_path_segments(archive) -> None:
    state = base_state()
    state["accounts"]["group/member"] = {"balance": 0}
    with pytest.raises(ValidationError, match="entry identifiers"):
        execute(archive, [transfer("alice", "bob", 1)], state=state)


def test_transfer_gas_follows_the_analytical_schedule(archive) -> None:
    outcome = execute(archive, [transfer("alice", "bob", 100)])
    result = outcome.receipt.transactions[0]
    assert result.gas_used == GAS_BASE + 3 * GAS_PER_WRITE + 1 * GAS_PER_EVENT + 3 * GAS_PER_READ
    assert outcome.receipt.total_gas_used == result.gas_used


def execute_with_gas_cap(archive, txs, cap):
    state = base_state()
    manifest = compile_batch(chain(archive, state), txs)
    manifest = dataclasses.replace(manifest, gas_parameters=dataclasses.replace(manifest.gas_parameters, max_gas_per_tx=cap))
    return ReferenceExecutor().execute(manifest, state, mode="both_comparison")


@pytest.mark.parametrize("margin", [-1, 0, 1])
def test_reference_gas_cap_is_inclusive(archive, margin) -> None:
    cost = GAS_BASE + 3 * GAS_PER_WRITE + GAS_PER_EVENT + 3 * GAS_PER_READ
    outcome = execute_with_gas_cap(archive, [transfer("alice", "bob", 1)], cost + margin)
    result, = outcome.receipt.transactions
    assert outcome.receipt.total_gas_used == result.gas_used == min(cost, cost + margin)
    if margin < 0:
        assert (result.status, result.abort_code) == (STATUS_ABORT, ABORT_CODE["OUT_OF_GAS"])
        assert not result.writes and not result.events
        assert result.sequence_number == 0 and outcome.final_state == base_state()
    else:
        assert result.status == STATUS_SUCCESS
        assert outcome.final_state["accounts"]["bob"]["balance"] == 501


def test_capped_vault_payment_leaves_sequence_and_capability_available(archive) -> None:
    txs = [vault_pay("agent:00", "cap:1", 1, "bob", 1), transfer("agent:00", "bob", 1)]
    outcome = execute_with_gas_cap(archive, txs, 99)
    payment, transfer_result = outcome.receipt.transactions
    assert (payment.abort_code, payment.gas_used) == (ABORT_CODE["OUT_OF_GAS"], 99)
    assert not payment.writes and not payment.events
    assert transfer_result.status == STATUS_SUCCESS and transfer_result.sequence_number == 1
    assert outcome.final_state["capabilities"] == base_state()["capabilities"]
    assert outcome.final_state["accounts"]["vault:alice"] == base_state()["accounts"]["vault:alice"]


@pytest.mark.parametrize("sequence,status,code", [
    (0, STATUS_ABORT, "OUT_OF_GAS"), (1, STATUS_DISCARD, "SEQUENCE_MISMATCH"),
])
def test_zero_cap_bounds_aborts_and_preserves_zero_gas_discards(archive, sequence, status, code) -> None:
    outcome = execute_with_gas_cap(archive, [transfer("alice", "bob", 0, sequence)], 0)
    result, = outcome.receipt.transactions
    assert (result.status, result.abort_code, result.gas_used) == (status, ABORT_CODE[code], 0)
    assert outcome.final_state == base_state()


def test_insufficient_funds_aborts_without_writes(archive) -> None:
    outcome = execute(archive, [transfer("alice", "bob", 10_000)])
    result = outcome.receipt.transactions[0]
    assert result.status == STATUS_ABORT
    assert result.abort_code == ABORT_CODE["INSUFFICIENT_FUNDS"]
    assert result.writes == ()
    assert result.gas_used > 0
    assert outcome.final_state["accounts"]["alice"]["balance"] == 1_000
    assert outcome.final_state["sequences"]["alice"] == 0


def test_sequence_mismatch_is_discarded(archive) -> None:
    outcome = execute(archive, [transfer("alice", "bob", 10, sequence=7)])
    result = outcome.receipt.transactions[0]
    assert result.status == STATUS_DISCARD
    assert result.abort_code == ABORT_CODE["SEQUENCE_MISMATCH"]
    assert result.gas_used == 0


def test_unknown_sender_aborts(archive) -> None:
    outcome = execute(archive, [transfer("nobody", "bob", 1)])
    assert outcome.receipt.transactions[0].status == STATUS_ABORT
    assert outcome.receipt.transactions[0].abort_code == ABORT_CODE["UNKNOWN_ACCOUNT"]


def test_non_positive_amount_aborts(archive) -> None:
    outcome = execute(archive, [transfer("alice", "bob", 0)])
    assert outcome.receipt.transactions[0].abort_code == ABORT_CODE["INVALID_AMOUNT"]


def test_source_cannot_differ_from_sender(archive) -> None:
    outcome = execute(
        archive,
        [{"sender": "alice", "sequence_number": 0, "payload": {"kind": "transfer", "from": "bob", "to": "alice", "amount": 1}}],
    )
    assert outcome.receipt.transactions[0].abort_code == ABORT_CODE["TRANSFER_SOURCE_MISMATCH"]


def test_vault_payment_moves_funds_and_consumes_budget(archive) -> None:
    outcome = execute(archive, [vault_pay("agent:00", "cap:1", 0, "bob", 100, statement="api-usage")])
    result = outcome.receipt.transactions[0]
    assert result.status == STATUS_SUCCESS
    assert outcome.final_state["accounts"]["bob"]["balance"] == 600
    assert outcome.final_state["accounts"]["vault:alice"]["balance"] == 300
    capability = outcome.final_state["capabilities"]["cap:1"]
    assert capability["budget_spent"] == 100
    assert capability["nonces"] == [0]
    event = result.events[0]
    assert event.type == "0xranvier::payment_vault::PaymentExecuted"
    assert event.data["budget_remaining"] == 200
    assert event.data["nonce"] == 0


def test_vault_rejects_recipient_outside_allowlist(archive) -> None:
    outcome = execute(archive, [vault_pay("agent:00", "cap:1", 0, "carol", 10)])
    assert outcome.receipt.transactions[0].abort_code == ABORT_CODE["VAULT_RECIPIENT_NOT_ALLOWED"]


def test_vault_rejects_expired_capability(archive) -> None:
    outcome = execute(archive, [vault_pay("agent:00", "cap:1", 0, "bob", 10)], timestamp=5_000)
    assert outcome.receipt.transactions[0].abort_code == ABORT_CODE["VAULT_CAPABILITY_EXPIRED"]


def test_vault_rejects_budget_overrun(archive) -> None:
    outcome = execute(archive, [vault_pay("agent:00", "cap:1", 0, "bob", 301)])
    assert outcome.receipt.transactions[0].abort_code == ABORT_CODE["VAULT_BUDGET_EXCEEDED"]


def test_cumulative_budget_is_enforced_across_transactions(archive) -> None:
    outcome = execute(
        archive,
        [
            vault_pay("agent:00", "cap:1", 0, "bob", 200, sequence=0),
            vault_pay("agent:00", "cap:1", 1, "bob", 200, sequence=1),
        ],
    )
    first, second = outcome.receipt.transactions
    assert first.status == STATUS_SUCCESS
    assert second.status == STATUS_ABORT
    assert second.abort_code == ABORT_CODE["VAULT_BUDGET_EXCEEDED"]
    assert outcome.final_state["capabilities"]["cap:1"]["budget_spent"] == 200


def test_vault_rejects_nonce_replay(archive) -> None:
    outcome = execute(
        archive,
        [
            vault_pay("agent:00", "cap:1", 0, "bob", 10, sequence=0),
            vault_pay("agent:00", "cap:1", 0, "bob", 10, sequence=1),
        ],
    )
    assert outcome.receipt.transactions[1].abort_code == ABORT_CODE["VAULT_NONCE_REPLAY"]


def test_vault_rejects_nonce_out_of_range(archive) -> None:
    outcome = execute(archive, [vault_pay("agent:00", "cap:1", 500, "bob", 10)])
    assert outcome.receipt.transactions[0].abort_code == ABORT_CODE["VAULT_NONCE_OUT_OF_RANGE"]


def test_vault_rejects_wrong_agent(archive) -> None:
    outcome = execute(archive, [vault_pay("agent:01", "cap:1", 0, "bob", 10)])
    assert outcome.receipt.transactions[0].abort_code == ABORT_CODE["VAULT_AGENT_MISMATCH"]


def test_vault_rejects_revoked_capability(archive) -> None:
    state = base_state()
    state["capabilities"]["cap:1"]["revoked"] = True
    outcome = execute(archive, [vault_pay("agent:00", "cap:1", 0, "bob", 10)], state=state)
    assert outcome.receipt.transactions[0].abort_code == ABORT_CODE["VAULT_CAPABILITY_REVOKED"]


def test_vault_rejects_unknown_capability(archive) -> None:
    outcome = execute(archive, [vault_pay("agent:00", "cap:missing", 0, "bob", 10)])
    assert outcome.receipt.transactions[0].abort_code == ABORT_CODE["VAULT_UNKNOWN_CAPABILITY"]


def test_vault_requires_vault_liquidity(archive) -> None:
    state = base_state()
    state["accounts"]["vault:alice"]["balance"] = 50
    outcome = execute(archive, [vault_pay("agent:00", "cap:1", 0, "bob", 100)], state=state)
    assert outcome.receipt.transactions[0].abort_code == ABORT_CODE["INSUFFICIENT_FUNDS"]


def test_hot_update_writes_shared_object(archive) -> None:
    outcome = execute(
        archive,
        [
            {"sender": "agent:00", "sequence_number": 0, "payload": {"kind": "hot_update", "object": "obj:1", "delta": 3}},
            {"sender": "agent:01", "sequence_number": 0, "payload": {"kind": "hot_update", "object": "obj:1", "delta": -2}},
        ],
    )
    assert outcome.final_state["objects"]["obj:1"]["value"] == 6
    assert outcome.receipt.transactions[1].events[0].data["previous"] == 8


def test_hot_update_underflow_aborts(archive) -> None:
    outcome = execute(archive, [{"sender": "agent:00", "sequence_number": 0, "payload": {"kind": "hot_update", "object": "obj:1", "delta": -50}}])
    assert outcome.receipt.transactions[0].abort_code == ABORT_CODE["OBJECT_UNDERFLOW"]


def test_read_observes_state_without_writing_it(archive) -> None:
    outcome = execute(archive, [{"sender": "agent:00", "sequence_number": 0, "payload": {"kind": "read", "key": "accounts/bob/balance"}}])
    result = outcome.receipt.transactions[0]
    assert result.status == STATUS_SUCCESS
    assert outcome.final_state["accounts"]["bob"]["balance"] == 500
    assert result.events[0].data["key"] == "accounts/bob/balance"
    assert result.gas_used == GAS_BASE + GAS_PER_WRITE + GAS_PER_EVENT + 2 * GAS_PER_READ


def test_unknown_transaction_kind_aborts(archive) -> None:
    outcome = execute(archive, [{"sender": "agent:00", "sequence_number": 0, "payload": {"kind": "teleport"}}])
    assert outcome.receipt.transactions[0].abort_code == ABORT_CODE["UNKNOWN_TRANSACTION_KIND"]


def test_parallel_only_matches_sequential_on_independent_transfers(archive) -> None:
    transactions = [
        transfer("alice", "bob", 10, 0),
        transfer("bob", "carol", 20, 0),
        transfer("carol", "alice", 5, 0),
    ]
    sequential = execute(archive, transactions, mode="sequential_only")
    parallel = execute(archive, transactions, mode="parallel_only")
    assert sequential.receipt.digest == parallel.receipt.digest
    assert sequential.final_state == parallel.final_state


def test_parallel_only_re_executes_shared_budget_contention(archive) -> None:
    transactions = [
        vault_pay("agent:00", "cap:1", 0, "bob", 150, 0),
        vault_pay("agent:00", "cap:1", 1, "bob", 150, 1),
        vault_pay("agent:00", "cap:1", 2, "bob", 150, 2),
    ]
    sequential = execute(archive, transactions, mode="sequential_only")
    parallel = execute(archive, transactions, mode="parallel_only")
    assert [item.status for item in sequential.receipt.transactions] == [
        STATUS_SUCCESS,
        STATUS_SUCCESS,
        STATUS_ABORT,
    ]
    assert sequential.receipt.digest == parallel.receipt.digest


def test_both_comparison_detects_divergence(archive, monkeypatch) -> None:
    class BrokenExecutor(ReferenceExecutor):
        def _run_optimistic(self, manifest, state):
            outcome = super()._run_optimistic(manifest, state)
            broken = outcome.receipt
            return type(outcome)(
                receipt=type(broken)(
                    manifest_digest=broken.manifest_digest,
                    parent_state_root=broken.parent_state_root,
                    final_state_root="00" * 32,
                    mode=broken.mode,
                    worker_name=broken.worker_name,
                    worker_version=broken.worker_version,
                    transactions=broken.transactions,
                    total_gas_used=broken.total_gas_used,
                ),
                final_state=outcome.final_state,
            )

    state = base_state()
    coordinator = chain(archive, state)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    executor = BrokenExecutor()
    try:
        executor.execute(manifest, state, mode="both_comparison")
    except ExecutionDivergenceError as error:
        assert "diverged" in str(error) or "different receipts" in str(error)
    else:  # pragma: no cover - defensive
        raise AssertionError("both_comparison did not detect the injected divergence")


def test_execute_rejects_state_that_does_not_match_parent_root(archive) -> None:
    state = base_state()
    coordinator = chain(archive, state)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    other = base_state()
    other["accounts"]["alice"]["balance"] = 1
    with pytest.raises(Exception):
        ReferenceExecutor().execute(manifest, other)


def test_apply_writes_creates_dotted_paths_and_prunes(archive) -> None:
    state = base_state()
    updated = apply_writes(state, [StateWrite("objects/obj:2", {"value": 9})])
    assert updated["objects"]["obj:2"] == {"value": 9}
    removed = apply_writes(updated, [StateWrite("objects/obj:2", deleted=True)])
    assert "obj:2" not in removed["objects"]
    assert "accounts" in removed


def test_self_transfer_conserves_the_balance(archive) -> None:
    outcome = execute(archive, [transfer("alice", "alice", 100)])
    result = outcome.receipt.transactions[0]
    assert result.status == STATUS_SUCCESS
    assert outcome.final_state["accounts"]["alice"]["balance"] == 1_000
    assert outcome.final_state["sequences"]["alice"] == 1
    # One sequence write, one transfer event, two reads.
    assert len(result.writes) == 1
    assert result.gas_used == GAS_BASE + GAS_PER_WRITE + GAS_PER_EVENT + 2 * GAS_PER_READ


def test_self_transfer_in_a_batch_conserves_the_balance(archive) -> None:
    state = base_state()
    outcome = execute(
        archive,
        [transfer("alice", "alice", 100), transfer("alice", "alice", 400, sequence=1)],
        state=state,
    )
    assert outcome.final_state["accounts"]["alice"]["balance"] == 1_000
    assert outcome.final_state["accounts"]["bob"]["balance"] == 500
    parallel = execute(
        archive,
        [transfer("alice", "alice", 100), transfer("alice", "alice", 400, sequence=1)],
        state=base_state(),
        mode="both_comparison",
    )
    assert parallel.receipt.digest == outcome.receipt.digest


def test_a_transaction_above_the_gas_limit_aborts_out_of_gas(archive) -> None:
    state = base_state()
    coordinator = chain(archive, state)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 100)])
    limited = dataclasses.replace(
        manifest,
        gas_parameters=GasParameters(max_gas_per_tx=1, gas_unit_price=100),
    )
    outcome = ReferenceExecutor().execute(limited, state, mode="sequential_only")
    result = outcome.receipt.transactions[0]
    assert result.status == STATUS_ABORT
    assert result.abort_code == ABORT_CODE["OUT_OF_GAS"]
    assert result.gas_used == 1
    assert result.writes == ()
    assert outcome.final_state["accounts"]["alice"]["balance"] == 1_000
    assert outcome.final_state["sequences"]["alice"] == 0


def test_a_gas_limit_at_the_cost_does_not_change_a_transaction(archive) -> None:
    state = base_state()
    coordinator = chain(archive, state)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 100)])
    baseline = ReferenceExecutor().execute(manifest, state, mode="sequential_only")
    exact = dataclasses.replace(
        manifest,
        gas_parameters=GasParameters(
            max_gas_per_tx=baseline.receipt.transactions[0].gas_used,
            gas_unit_price=100,
        ),
    )
    limited = ReferenceExecutor().execute(exact, state, mode="sequential_only")
    assert limited.receipt.transactions == baseline.receipt.transactions
    assert limited.receipt.final_state_root == baseline.receipt.final_state_root


def test_the_gas_limit_applies_to_parallel_execution_too(archive) -> None:
    state = base_state()
    coordinator = chain(archive, state)
    manifest = compile_batch(
        coordinator,
        [transfer("alice", "bob", 10), transfer("carol", "bob", 10)],
    )
    limited = dataclasses.replace(
        manifest,
        gas_parameters=GasParameters(max_gas_per_tx=1, gas_unit_price=100),
    )
    executor = ReferenceExecutor()
    serial = executor.execute(limited, state, mode="sequential_only")
    parallel = executor.execute(limited, state, mode="parallel_only")
    assert serial.receipt.digest == parallel.receipt.digest
    for result in serial.receipt.transactions:
        assert result.status == STATUS_ABORT
        assert result.abort_code == ABORT_CODE["OUT_OF_GAS"]
