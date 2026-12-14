"""Deterministic reference state machine shared by the coordinator and validators.

The reference executor is a pure Python implementation of the Ranvier execution
contract. It exists for three reasons:

1. The coordinator needs a serial baseline to compare the worker layer against.
2. Validators need an independent replay engine that does not share code with the
   miner worker process.
3. Tests need a deterministic oracle for the Rust core.

It models the semantics the Move module enforces (allowlist, cumulative budget,
expiration, nonce single use, sequence numbers) with an analytical gas schedule.
The production worker executes the same transactions inside the Move VM and
reports the VM gas meter instead, so gas values from this engine must never be
mixed with values from the VM in a single commitment.

The reference meter compares each proposed result's analytical gas to the
manifest's max_gas_per_tx. Equality is allowed. A higher cost replaces the
result with OUT_OF_GAS, records the limit as gas used and commits no effects.
This is receipt accounting, not a CPU limit. gas_unit_price charges no coin fee.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .models import (
    EventRecord,
    ExecutionDivergenceError,
    InputManifest,
    MAX_SAFE_INTEGER,
    ResultReceipt,
    StateWrite,
    STATUS_ABORT,
    STATUS_DISCARD,
    STATUS_SUCCESS,
    Transaction,
    TransactionResult,
    canonical_json,
    parse_reference_json,
    digest_hex,
    sha256_hex,
    ValidationError,
)

__all__ = [
    "ABORT_CODE",
    "GAS_BASE",
    "GAS_PER_BYTE",
    "GAS_PER_EVENT",
    "GAS_PER_READ",
    "GAS_PER_WRITE",
    "UNIT_SCALE",
    "ExecutionOutcome",
    "ReferenceExecutor",
    "empty_state",
    "state_root",
    "apply_writes",
    "apply_result_writes",
    "state_to_json",
    "state_from_json",
    "snapshot_state",
    "account_key",
    "sequence_key",
    "balance_key",
    "object_key",
    "budget_key",
    "nonce_key",
]

# Abort codes mirror the Move abort constants in move/sources/payment_vault.move.
ABORT_CODE = {
    "INVALID_AMOUNT": 1,
    "INSUFFICIENT_FUNDS": 2,
    "SEQUENCE_MISMATCH": 3,
    "UNKNOWN_ACCOUNT": 4,
    "UNKNOWN_TRANSACTION_KIND": 5,
    "OBJECT_UNDERFLOW": 6,
    "PAYLOAD_MALFORMED": 7,
    "TRANSFER_SOURCE_MISMATCH": 8,
    "OUT_OF_GAS": 9,
    "BALANCE_OVERFLOW": 10,
    "SEQUENCE_EXHAUSTED": 11,
    "VAULT_UNKNOWN_CAPABILITY": 201,
    "VAULT_RECIPIENT_NOT_ALLOWED": 202,
    "VAULT_CAPABILITY_EXPIRED": 203,
    "VAULT_BUDGET_EXCEEDED": 204,
    "VAULT_NONCE_REPLAY": 205,
    "VAULT_NONCE_OUT_OF_RANGE": 206,
    "VAULT_CAPABILITY_REVOKED": 207,
    "VAULT_AGENT_MISMATCH": 208,
}

# Analytical gas schedule. Values are deterministic and documented, not measured.
GAS_BASE = 8
GAS_PER_WRITE = 21
GAS_PER_EVENT = 13
GAS_PER_READ = 5
GAS_PER_BYTE = 1

# Balances and budgets are integers in base units. 1 unit = 1e-8 of the display coin.
UNIT_SCALE = 100_000_000


def empty_state() -> dict[str, Any]:
    return {"accounts": {}, "capabilities": {}, "objects": {}, "sequences": {}}


def state_to_json(state: Mapping[str, Any]) -> bytes:
    return canonical_json(_normalize_state(state))


def state_from_json(blob: bytes | str) -> dict[str, Any]:
    return _normalize_state(parse_reference_json(blob))


def _normalize_state(state: Mapping[str, Any]) -> dict[str, Any]:
    """Sort and validate a state mapping so that its digest is stable."""

    if not isinstance(state, Mapping):
        raise ValidationError("state: expected an object")
    normalized: dict[str, Any] = {}
    for section in ("accounts", "capabilities", "objects", "sequences"):
        entries = state.get(section, {})
        if not isinstance(entries, Mapping):
            raise ValidationError(f"state.{section}: expected an object")
        normalized[section] = {str(key): _normalize_value(value) for key, value in sorted(entries.items())}
    unknown = sorted(set(state) - set(normalized))
    if unknown:
        raise ValidationError(f"state: unknown sections {unknown}")
    return normalized


def _normalize_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _normalize_value(item) for key, item in sorted(value.items())}
    if isinstance(value, (list, tuple)):
        return [_normalize_value(item) for item in value]
    return value


def _unsigned_safe_integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_SAFE_INTEGER


def _valid_capability_field(name: str, value: Any) -> bool:
    if name in ("agent", "vault"):
        return isinstance(value, str)
    if name == "revoked":
        return isinstance(value, bool)
    if name in ("budget_total", "budget_spent", "expires_at", "nonce_min", "nonce_max"):
        return _unsigned_safe_integer(value)
    if name == "nonces":
        return isinstance(value, list) and all(_unsigned_safe_integer(n) for n in value)
    if name == "allowed_recipients":
        return isinstance(value, list) and all(isinstance(item, str) for item in value)
    return True  # Extension fields are opaque.


def _check_snapshot(state: Mapping[str, Any]) -> None:
    """Validate normalized state once at execution admission, without changing the hash preimage."""
    for section, entries in state.items():
        for key, entry in entries.items():
            if "/" in key:
                raise ValidationError("state: entry identifiers cannot contain the write path separator '/'")
            if section == "accounts":
                if not isinstance(entry, Mapping) or not _unsigned_safe_integer(entry.get("balance")):
                    raise ValidationError(f"state.accounts.{key}: expected a nonnegative safe integer balance")
            elif section == "sequences" and not _unsigned_safe_integer(entry):
                raise ValidationError(f"state.sequences.{key}: expected a nonnegative safe integer")
            elif section == "capabilities":
                if not isinstance(entry, Mapping):
                    raise ValidationError(f"state.capabilities.{key}: expected an object")
                for name, value in entry.items():
                    if not _valid_capability_field(name, value):
                        raise ValidationError(f"state.capabilities.{key}.{name}: unsupported type or range")


def state_root(state: Mapping[str, Any]) -> str:
    return sha256_hex(state_to_json(state))


def snapshot_state(state: Mapping[str, Any]) -> dict[str, Any]:
    return copy.deepcopy(_normalize_state(state))


def account_key(address: str) -> str:
    return f"accounts/{address}"


def sequence_key(address: str) -> str:
    return f"sequences/{address}"


def balance_key(address: str) -> str:
    return f"accounts/{address}/balance"


def object_key(object_id: str) -> str:
    return f"objects/{object_id}"


def budget_key(capability_id: str) -> str:
    return f"capabilities/{capability_id}"


def nonce_key(capability_id: str, nonce: int) -> str:
    return f"capabilities/{capability_id}/nonces/{nonce}"


def _get_balance(state: Mapping[str, Any], address: str) -> int | None:
    account = state.get("accounts", {}).get(address)
    if account is None:
        return None
    return int(account.get("balance", 0))


def _sequence(state: Mapping[str, Any], address: str) -> int | None:
    value = state.get("sequences", {}).get(address)
    return None if value is None else int(value)


def apply_writes(state: Mapping[str, Any], writes: Iterable[StateWrite]) -> dict[str, Any]:
    """Apply a list of hierarchical writes to a state and return a new state.

    Writes address the structured state with slash separated paths, for example
    ``accounts/alice/balance``. The state is a nested mapping with four sections:
    accounts, capabilities, objects, and sequences.
    """

    result = snapshot_state(state)
    for write in writes:
        parts = write.key.split("/")
        if len(parts) < 2:
            raise ValidationError(f"write.key: {write.key} does not address a section and an entry")
        section = parts[0]
        if section not in result:
            raise ValidationError(f"write.key: unknown section {section}")
        cursor: dict[str, Any] = result[section]
        for part in parts[1:-1]:
            node = cursor.get(part)
            if node is None:
                node = {}
                cursor[part] = node
            if not isinstance(node, dict):
                raise ValidationError(f"write.key: {write.key} traverses a scalar value")
            cursor = node
        leaf = parts[-1]
        if write.deleted:
            cursor.pop(leaf, None)
            _prune_empty(result, parts)
        else:
            cursor[leaf] = _normalize_value(write.value)
    return _normalize_state(result)


def _prune_empty(result: dict[str, Any], parts: list[str]) -> None:
    # Remove empty intermediate mappings so that two equivalent states always
    # serialize to the same bytes.
    section = parts[0]
    chain: list[dict[str, Any]] = [result[section]]
    cursor = result[section]
    for part in parts[1:-1]:
        cursor = cursor.get(part, {})
        if not isinstance(cursor, dict):
            return
        chain.append(cursor)
    for depth in range(len(chain) - 1, 0, -1):
        if not chain[depth]:
            parent = chain[depth - 1]
            key = parts[depth]
            parent.pop(key, None)


def apply_result_writes(state: Mapping[str, Any], results: Iterable[TransactionResult]) -> dict[str, Any]:
    writes: list[StateWrite] = []
    for result in results:
        if result.status == STATUS_SUCCESS:
            writes.extend(result.writes)
    return apply_writes(state, writes)


@dataclass(frozen=True, slots=True)
class ExecutionOutcome:
    receipt: ResultReceipt
    final_state: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class _Context:
    manifest: InputManifest
    block_timestamp: int


def _balance_writes(state: Mapping[str, Any], moves: list[tuple[str, int]]) -> list[StateWrite] | None:
    """Turn balance deltas into state writes, accumulating per account first.

    A transfer between one account and itself nets to zero and produces no balance
    write at all. Writing the debit and the credit independently let the credit
    overwrite the debit whenever the two addresses matched, which created funds out
    of nowhere. The order of first appearance is preserved so the committed write
    order stays identical to the reference encoder.
    """

    order: list[str] = []
    totals: dict[str, int] = {}
    for address, delta in moves:
        if address not in totals:
            order.append(address)
        totals[address] = totals.get(address, 0) + delta
    writes: list[StateWrite] = []
    for address in order:
        delta = totals[address]
        if delta == 0:
            continue
        base = _get_balance(state, address)
        if base is None:
            continue
        if base + delta > MAX_SAFE_INTEGER:
            return None
        writes.append(StateWrite(balance_key(address), base + delta))
    return writes


def _gas(writes: int, events: int, reads: int, bytes_read: int = 0) -> int:
    return GAS_BASE + writes * GAS_PER_WRITE + events * GAS_PER_EVENT + reads * GAS_PER_READ + bytes_read * GAS_PER_BYTE


class ReferenceExecutor:
    """Deterministic execution of a manifest against a state snapshot."""

    name = "ranvier-reference"
    version = "0.1.0"

    def __init__(self, name: str | None = None, version: str | None = None) -> None:
        self.name = name or type(self).name
        self.version = version or type(self).version

    # -- public API ---------------------------------------------------------

    def execute(
        self,
        manifest: InputManifest,
        state: Mapping[str, Any],
        mode: str = "sequential_only",
    ) -> ExecutionOutcome:
        if mode not in ("sequential_only", "parallel_only", "both_comparison"):
            raise ValidationError(f"mode: unknown execution mode {mode}")
        if manifest.vm.name != self.name or manifest.vm.version != self.version:
            raise ValidationError(
                "manifest: the batch is pinned to "
                f"{manifest.vm.name} {manifest.vm.version}, which this executor ({self.name} {self.version}) "
                "cannot claim"
            )
        normalized = _normalize_state(state)
        _check_snapshot(normalized)
        if state_root(normalized) != manifest.parent_state_root:
            raise ValidationError(
                "state: the provided snapshot does not hash to the parent state root of the manifest"
            )
        sequential = self._run_sequential(manifest, normalized)
        if mode == "sequential_only":
            return sequential
        parallel = self._run_optimistic(manifest, normalized)
        if mode == "parallel_only":
            return parallel
        self._check_receipts(sequential.receipt, parallel.receipt)
        return sequential

    @staticmethod
    def _check_receipts(sequential: ResultReceipt, parallel: ResultReceipt) -> None:
        if sequential.digest != parallel.digest:
            raise ExecutionDivergenceError(
                "both_comparison: sequential and parallel execution produced different receipts "
                f"({sequential.digest} vs {parallel.digest})"
            )

    def execute_receipt(
        self,
        manifest: InputManifest,
        state: Mapping[str, Any],
        mode: str = "sequential_only",
    ) -> ResultReceipt:
        return self.execute(manifest, state, mode=mode).receipt

    # -- runners ------------------------------------------------------------

    def _run_sequential(self, manifest: InputManifest, state: Mapping[str, Any]) -> ExecutionOutcome:
        context = _Context(manifest=manifest, block_timestamp=manifest.block_context.timestamp_secs)
        working = snapshot_state(state)
        results: list[TransactionResult] = []
        for transaction in manifest.transactions:
            result = self._execute_one(context, transaction, working)
            results.append(result)
            if result.status == STATUS_SUCCESS:
                working = apply_writes(working, result.writes)
        return self._build_outcome(manifest, state, working, results, "sequential_only")

    def _run_optimistic(self, manifest: InputManifest, state: Mapping[str, Any]) -> ExecutionOutcome:
        """Block-STM shaped optimistic pass with conflict re-execution.

        Every transaction is first executed against the snapshot. Transactions whose
        read or write sets collide with an earlier transaction are re-executed in
        index order until the batch reaches a fixed point. The final state must be
        identical to the sequential result, which the both_comparison mode asserts.
        """

        context = _Context(manifest=manifest, block_timestamp=manifest.block_context.timestamp_secs)
        snapshot = snapshot_state(state)
        provisional: list[TransactionResult | None] = [None] * len(manifest.transactions)
        read_sets: list[set[str]] = [set() for _ in manifest.transactions]
        write_sets: list[set[str]] = [set() for _ in manifest.transactions]

        for position, transaction in enumerate(manifest.transactions):
            result, reads = self._execute_with_reads(context, transaction, snapshot)
            provisional[position] = result
            read_sets[position] = reads
            write_sets[position] = {write.key for write in result.writes}

        conflicting = {position for position in range(len(provisional)) if provisional[position].status != STATUS_SUCCESS}
        conflicting |= self._conflicts(provisional, read_sets, write_sets)

        if conflicting:
            working = snapshot_state(state)
            final: list[TransactionResult | None] = [None] * len(manifest.transactions)
            for position, transaction in enumerate(manifest.transactions):
                if position in conflicting:
                    result = self._execute_one(context, transaction, working)
                else:
                    result = provisional[position]
                assert result is not None
                final[position] = result
                if result.status == STATUS_SUCCESS:
                    working = apply_writes(working, result.writes)
            # A fixed point check: replaying the whole batch sequentially must match.
            repaired = self._run_sequential(manifest, state)
            results = [item for item in final if item is not None]
            for left, right in zip(results, repaired.receipt.transactions):
                if left.to_dict() != right.to_dict():
                    raise ExecutionDivergenceError(
                        f"optimistic execution diverged from sequential at index {left.index}"
                    )
            return self._build_outcome(manifest, state, working, results, "parallel_only")

        working = snapshot_state(state)
        for result in provisional:
            assert result is not None
            if result.status == STATUS_SUCCESS:
                working = apply_writes(working, result.writes)
        results = [result for result in provisional if result is not None]
        return self._build_outcome(manifest, state, working, results, "parallel_only")

    @staticmethod
    def _conflicts(
        provisional: list[TransactionResult | None],
        read_sets: list[set[str]],
        write_sets: list[set[str]],
    ) -> set[int]:
        conflicting: set[int] = set()
        written: set[str] = set()
        for position in range(len(provisional)):
            if read_sets[position] & written:
                conflicting.add(position)
            if write_sets[position] & written:
                conflicting.add(position)
            written |= write_sets[position]
        return conflicting

    def _build_outcome(
        self,
        manifest: InputManifest,
        parent_state: Mapping[str, Any],
        final_state: Mapping[str, Any],
        results: list[TransactionResult],
        mode: str,
    ) -> ExecutionOutcome:
        receipt = ResultReceipt(
            manifest_digest=manifest.digest,
            parent_state_root=state_root(parent_state),
            final_state_root=state_root(final_state),
            mode=mode,
            # The manifest pins the VM identity, so every honest executor records
            # the same provenance and the commitment is reproducible.
            worker_name=manifest.vm.name,
            worker_version=manifest.vm.version,
            transactions=tuple(results),
            total_gas_used=sum(result.gas_used for result in results),
        )
        return ExecutionOutcome(receipt=receipt, final_state=_normalize_state(final_state))

    # -- single transaction semantics --------------------------------------

    def _execute_one(
        self,
        context: _Context,
        transaction: Transaction,
        state: Mapping[str, Any],
    ) -> TransactionResult:
        result, _ = self._execute_with_reads(context, transaction, state)
        return result

    def _execute_with_reads(
        self,
        context: _Context,
        transaction: Transaction,
        state: Mapping[str, Any],
    ) -> tuple[TransactionResult, set[str]]:
        """Execute one transaction under the gas limit the manifest fixes.

        This is the single funnel for every execution path, including the optimistic
        provisional pass, so a transaction that would consume more than
        ``max_gas_per_tx`` becomes an out of gas abort everywhere. Enforcing the limit
        in only the sequential path would let a parallel pass report a different
        result for the same transaction.
        """

        result, reads = self._execute_unmetered(context, transaction, state)
        limit = context.manifest.gas_parameters.max_gas_per_tx
        if result.gas_used <= limit:
            return result, reads
        return (
            self._abort(
                transaction,
                ABORT_CODE["OUT_OF_GAS"],
                max(0, limit),
                state,
                transaction.sender,
            ),
            reads,
        )

    def _execute_unmetered(
        self,
        context: _Context,
        transaction: Transaction,
        state: Mapping[str, Any],
    ) -> tuple[TransactionResult, set[str]]:
        reads: set[str] = set()
        payload = transaction.payload
        kind = payload.get("kind")
        sender = transaction.sender

        if sender not in state.get("accounts", {}):
            # Keep the read set complete: `accounts/{sender}` exists exactly once a
            # transaction writes `accounts/{sender}/balance`, so the membership
            # check depends on that key. Mirrors the Rust executor trace.
            reads.add(balance_key(sender))
            return (
                self._abort(transaction, ABORT_CODE["UNKNOWN_ACCOUNT"], _gas(0, 0, 0), state, sender),
                reads,
            )

        current_sequence = _sequence(state, sender)
        reads.add(sequence_key(sender))
        if current_sequence is None:
            return (
                self._discard(transaction, ABORT_CODE["SEQUENCE_MISMATCH"], state),
                reads,
            )
        if current_sequence != transaction.sequence_number:
            return (
                self._discard(transaction, ABORT_CODE["SEQUENCE_MISMATCH"], state),
                reads,
            )

        if current_sequence == MAX_SAFE_INTEGER:
            return (self._discard(transaction, ABORT_CODE["SEQUENCE_EXHAUSTED"], state), reads)

        if kind == "transfer":
            return self._transfer(context, transaction, state, reads)
        if kind == "vault_pay":
            return self._vault_pay(context, transaction, state, reads)
        if kind == "hot_update":
            return self._hot_update(context, transaction, state, reads)
        if kind == "read":
            return self._read(context, transaction, state, reads)
        return (
            self._abort(transaction, ABORT_CODE["UNKNOWN_TRANSACTION_KIND"], _gas(0, 0, 0), state, sender),
            reads,
        )

    def _transfer(
        self,
        context: _Context,
        transaction: Transaction,
        state: Mapping[str, Any],
        reads: set[str],
    ) -> tuple[TransactionResult, set[str]]:
        payload = transaction.payload
        sender = transaction.sender
        source = payload.get("from", sender)
        destination = payload.get("to")
        amount = payload.get("amount")

        if not isinstance(source, str) or not isinstance(destination, str) or type(amount) is not int:
            return (self._abort(transaction, ABORT_CODE["PAYLOAD_MALFORMED"], _gas(0, 0, 0), state, sender), reads)
        if amount <= 0:
            return (self._abort(transaction, ABORT_CODE["INVALID_AMOUNT"], _gas(0, 0, 0), state, sender), reads)

        reads.add(balance_key(source))
        reads.add(balance_key(destination))
        source_balance = _get_balance(state, source)
        destination_balance = _get_balance(state, destination)
        if source_balance is None or destination_balance is None:
            return (self._abort(transaction, ABORT_CODE["UNKNOWN_ACCOUNT"], _gas(0, 0, 0), state, sender), reads)
        if source != sender:
            # Only the vault module may move funds out of another account.
            return (
                self._abort(transaction, ABORT_CODE["TRANSFER_SOURCE_MISMATCH"], _gas(0, 0, 0), state, sender),
                reads,
            )
        if source_balance < amount:
            return (
                self._abort(transaction, ABORT_CODE["INSUFFICIENT_FUNDS"], _gas(0, 0, 2), state, sender),
                reads,
            )

        writes = _balance_writes(state, [(source, -amount), (destination, amount)])
        if writes is None:
            return (self._abort(transaction, ABORT_CODE["BALANCE_OVERFLOW"], _gas(0, 0, 2), state, sender), reads)
        writes.append(StateWrite(sequence_key(sender), transaction.sequence_number + 1))
        events = [
            EventRecord(
                "0x1::coin::TransferEvent",
                {"from": source, "to": destination, "amount": amount},
            )
        ]
        result = TransactionResult(
            index=transaction.index,
            status=STATUS_SUCCESS,
            abort_code=None,
            gas_used=_gas(len(writes), len(events), len(reads)),
            sequence_number=transaction.sequence_number + 1,
            writes=tuple(writes),
            events=tuple(events),
        )
        return result, reads

    def _vault_pay(
        self,
        context: _Context,
        transaction: Transaction,
        state: Mapping[str, Any],
        reads: set[str],
    ) -> tuple[TransactionResult, set[str]]:
        payload = transaction.payload
        sender = transaction.sender
        capability_id = payload.get("capability")
        nonce = payload.get("nonce")
        recipient = payload.get("to")
        amount = payload.get("amount")
        statement = payload.get("statement", "")

        if not isinstance(capability_id, str) or not isinstance(recipient, str):
            return (self._abort(transaction, ABORT_CODE["PAYLOAD_MALFORMED"], _gas(0, 0, 0), state, sender), reads)
        if not isinstance(nonce, int) or isinstance(nonce, bool) or not isinstance(amount, int) or isinstance(amount, bool):
            return (self._abort(transaction, ABORT_CODE["PAYLOAD_MALFORMED"], _gas(0, 0, 0), state, sender), reads)
        if not isinstance(statement, str):
            return (self._abort(transaction, ABORT_CODE["PAYLOAD_MALFORMED"], _gas(0, 0, 0), state, sender), reads)
        if amount <= 0:
            return (self._abort(transaction, ABORT_CODE["INVALID_AMOUNT"], _gas(0, 0, 0), state, sender), reads)

        reads.add(budget_key(capability_id))
        capability = state.get("capabilities", {}).get(capability_id)
        if capability is None:
            return (
                self._abort(transaction, ABORT_CODE["VAULT_UNKNOWN_CAPABILITY"], _gas(0, 0, 1), state, sender),
                reads,
            )

        if capability.get("agent") != sender:
            return (
                self._abort(transaction, ABORT_CODE["VAULT_AGENT_MISMATCH"], _gas(0, 0, 1), state, sender),
                reads,
            )
        if capability.get("revoked", False):
            return (
                self._abort(transaction, ABORT_CODE["VAULT_CAPABILITY_REVOKED"], _gas(0, 0, 1), state, sender),
                reads,
            )
        if context.block_timestamp > int(capability.get("expires_at", 0)):
            return (
                self._abort(transaction, ABORT_CODE["VAULT_CAPABILITY_EXPIRED"], _gas(0, 0, 1), state, sender),
                reads,
            )

        nonce_min = int(capability.get("nonce_min", 0))
        nonce_max = int(capability.get("nonce_max", 0))
        if nonce < nonce_min or nonce >= nonce_max:
            return (
                self._abort(transaction, ABORT_CODE["VAULT_NONCE_OUT_OF_RANGE"], _gas(0, 0, 1), state, sender),
                reads,
            )

        reads.add(nonce_key(capability_id, nonce))
        used_nonces = capability.get("nonces", ())
        if nonce in used_nonces:
            return (
                self._abort(transaction, ABORT_CODE["VAULT_NONCE_REPLAY"], _gas(0, 0, 2), state, sender),
                reads,
            )

        allowed = capability.get("allowed_recipients", ())
        if recipient not in allowed:
            return (
                self._abort(transaction, ABORT_CODE["VAULT_RECIPIENT_NOT_ALLOWED"], _gas(0, 0, 1), state, sender),
                reads,
            )

        budget_total = int(capability.get("budget_total", 0))
        budget_spent = int(capability.get("budget_spent", 0))
        if budget_spent + amount > budget_total:
            return (
                self._abort(transaction, ABORT_CODE["VAULT_BUDGET_EXCEEDED"], _gas(0, 0, 1), state, sender),
                reads,
            )

        vault_address = capability.get("vault")
        if not isinstance(vault_address, str):
            return (
                self._abort(transaction, ABORT_CODE["VAULT_UNKNOWN_CAPABILITY"], _gas(0, 0, 1), state, sender),
                reads,
            )
        reads.add(balance_key(vault_address))
        reads.add(balance_key(recipient))
        vault_balance = _get_balance(state, vault_address)
        recipient_balance = _get_balance(state, recipient)
        if vault_balance is None:
            return (
                self._abort(transaction, ABORT_CODE["VAULT_UNKNOWN_CAPABILITY"], _gas(0, 0, 1), state, sender),
                reads,
            )
        if recipient_balance is None:
            return (
                self._abort(transaction, ABORT_CODE["UNKNOWN_ACCOUNT"], _gas(0, 0, 2), state, sender),
                reads,
            )
        if vault_balance < amount:
            return (
                self._abort(transaction, ABORT_CODE["INSUFFICIENT_FUNDS"], _gas(0, 0, 2), state, sender),
                reads,
            )

        new_spent = budget_spent + amount
        capability_after = dict(capability)
        capability_after["budget_spent"] = new_spent
        capability_after["nonces"] = sorted(list(used_nonces) + [nonce])

        writes = _balance_writes(state, [(vault_address, -amount), (recipient, amount)])
        if writes is None:
            return (self._abort(transaction, ABORT_CODE["BALANCE_OVERFLOW"], _gas(0, 0, 2), state, sender), reads)
        writes.append(StateWrite(budget_key(capability_id), capability_after))
        writes.append(StateWrite(sequence_key(sender), transaction.sequence_number + 1))
        events = [
            EventRecord(
                "0xranvier::payment_vault::PaymentExecuted",
                {
                    "vault": vault_address,
                    "owner": capability.get("owner"),
                    "capability_id": capability_id,
                    "agent": sender,
                    "nonce": nonce,
                    "recipient": recipient,
                    "amount": amount,
                    "budget_spent": new_spent,
                    "budget_remaining": budget_total - new_spent,
                    "statement_digest": digest_hex({"statement": statement}),
                    "executed_at_secs": context.block_timestamp,
                },
            )
        ]
        result = TransactionResult(
            index=transaction.index,
            status=STATUS_SUCCESS,
            abort_code=None,
            gas_used=_gas(len(writes), len(events), len(reads)),
            sequence_number=transaction.sequence_number + 1,
            writes=tuple(writes),
            events=tuple(events),
        )
        return result, reads

    def _hot_update(
        self,
        context: _Context,
        transaction: Transaction,
        state: Mapping[str, Any],
        reads: set[str],
    ) -> tuple[TransactionResult, set[str]]:
        payload = transaction.payload
        sender = transaction.sender
        object_id = payload.get("object")
        delta = payload.get("delta")
        if not isinstance(object_id, str) or not isinstance(delta, int) or isinstance(delta, bool):
            return (self._abort(transaction, ABORT_CODE["PAYLOAD_MALFORMED"], _gas(0, 0, 0), state, sender), reads)

        reads.add(object_key(object_id))
        entry = state.get("objects", {}).get(object_id)
        # Arbitrary objects can be read; only an integer counter can be updated.
        current = entry.get("value") if isinstance(entry, Mapping) else None
        if not isinstance(current, int) or isinstance(current, bool):
            return (self._abort(transaction, ABORT_CODE["UNKNOWN_ACCOUNT"], _gas(0, 0, 1), state, sender), reads)
        updated = current + delta
        if updated < 0:
            return (self._abort(transaction, ABORT_CODE["OBJECT_UNDERFLOW"], _gas(0, 0, 1), state, sender), reads)

        writes = [
            StateWrite(object_key(object_id), {"value": updated}),
            StateWrite(sequence_key(sender), transaction.sequence_number + 1),
        ]
        events = [
            EventRecord(
                "0xranvier::state::ObjectUpdated",
                {"object": object_id, "previous": current, "value": updated, "writer": sender},
            )
        ]
        result = TransactionResult(
            index=transaction.index,
            status=STATUS_SUCCESS,
            abort_code=None,
            gas_used=_gas(len(writes), len(events), len(reads)),
            sequence_number=transaction.sequence_number + 1,
            writes=tuple(writes),
            events=tuple(events),
        )
        return result, reads

    def _read(
        self,
        context: _Context,
        transaction: Transaction,
        state: Mapping[str, Any],
        reads: set[str],
    ) -> tuple[TransactionResult, set[str]]:
        payload = transaction.payload
        sender = transaction.sender
        key = payload.get("key")
        if not isinstance(key, str) or not key:
            return (self._abort(transaction, ABORT_CODE["PAYLOAD_MALFORMED"], _gas(0, 0, 0), state, sender), reads)

        reads.add(key)
        value = _lookup(state, key)
        writes = [StateWrite(sequence_key(sender), transaction.sequence_number + 1)]
        events = [
            EventRecord(
                "0xranvier::state::ReadObserved",
                {"key": key, "value_digest": digest_hex(value), "reader": sender},
            )
        ]
        result = TransactionResult(
            index=transaction.index,
            status=STATUS_SUCCESS,
            abort_code=None,
            gas_used=_gas(len(writes), len(events), len(reads)),
            sequence_number=transaction.sequence_number + 1,
            writes=tuple(writes),
            events=tuple(events),
        )
        return result, reads

    def _abort(
        self,
        transaction: Transaction,
        abort_code: int,
        gas_used: int,
        state: Mapping[str, Any],
        sender: str,
    ) -> TransactionResult:
        sequence = _sequence(state, sender)
        return TransactionResult(
            index=transaction.index,
            status=STATUS_ABORT,
            abort_code=abort_code,
            gas_used=gas_used,
            sequence_number=0 if sequence is None else sequence,
            writes=(),
            events=(),
        )

    def _discard(self, transaction: Transaction, abort_code: int, state: Mapping[str, Any]) -> TransactionResult:
        sequence = _sequence(state, transaction.sender)
        return TransactionResult(
            index=transaction.index,
            status=STATUS_DISCARD,
            abort_code=abort_code,
            gas_used=0,
            sequence_number=0 if sequence is None else sequence,
            writes=(),
            events=(),
        )


def _lookup(state: Mapping[str, Any], key: str) -> Any:
    parts = key.split("/")
    cursor: Any = state
    for part in parts:
        if not isinstance(cursor, Mapping) or part not in cursor:
            return None
        cursor = cursor[part]
    return cursor
