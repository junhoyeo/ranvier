"""Validator role: replay verification, bounded latency scoring, checkpoints.

A validator never trusts a miner receipt. It rebuilds the receipt from the manifest
and the parent state snapshot with its own executor, then compares every semantic
field: status, abort code, state writes, emitted events, gas, sequence numbers, and
the final state root. Any difference, including a receipt that fails to abort a
policy violating transaction, produces a zero score for the batch.

Scoring follows the bounded latency utility in the proposal:

    u = C * D * (tau / (tau + L))

where C is exact correctness (1 or 0), D is deadline compliance (1 when the
measured latency is within the deadline, 0 otherwise), L is the measured latency in
milliseconds, and tau is the latency at which a correct miner earns half of the
maximum utility. A timeout counts as deadline failure, so dropping a hard batch
never improves a miner score.
"""

from __future__ import annotations

import hashlib
import random
import time
from dataclasses import dataclass
from typing import Any, Mapping, Protocol, Sequence

from .archive import ContentAddressedArchive
from .models import (
    CheckpointEntry,
    CheckpointManifest,
    InputManifest,
    RanvierError,
    ResultReceipt,
    ValidationError,
    ZERO_DIGEST,
    canonical_json,
    digest_hex,
    sha256_hex,
)
from .miner import SignedReceipt
from .state import (
    ReferenceExecutor,
    empty_state,
    snapshot_state,
    state_root,
)

__all__ = [
    "PROFILES",
    "Workload",
    "WorkloadGenerator",
    "VerificationOutcome",
    "BatchScore",
    "Validator",
    "bounded_latency_utility",
    "WeightsCommit",
    "SubtensorWeightClient",
    "MockSubtensorClient",
    "CheckpointPublisher",
    "ValidationError",
]

PROFILES = (
    "independent_transfers",
    "shared_budget_contention",
    "hot_object_updates",
    "read_heavy_queries",
    "policy_violation_traps",
)

DEFAULT_TAU_MS = 250
DEFAULT_DEADLINE_MS = 2_000
U16_MAX = 65_535


class ValidatorError(RanvierError):
    """Raised when a validator cannot process a batch."""


# -- workload generation ---------------------------------------------------


@dataclass(frozen=True, slots=True)
class Workload:
    profile: str
    seed: int
    state: Mapping[str, Any]
    transactions: tuple[Mapping[str, Any], ...]

    @property
    def parent_state_root(self) -> str:
        return state_root(self.state)


class WorkloadGenerator:
    """Deterministic multi profile batch generator.

    Seeds rotate every round from the previous seed, the round number, and the
    parent block hash, so a miner cannot reuse cached outputs for a batch it saw
    before. The generated state and transactions are fully determined by the seed.
    """

    def __init__(self, seed: int | str) -> None:
        if isinstance(seed, str):
            seed = int(seed, 16) if len(seed) == 64 else int(seed)
        self.seed = int(seed)

    @staticmethod
    def rotate_seed(previous_seed: str | int, round_number: int, block_hash: str) -> str:
        material = canonical_json(
            {
                "kind": "ranvier/batch-seed/v1",
                "previous": str(previous_seed),
                "round": round_number,
                "block_hash": block_hash,
            }
        )
        return sha256_hex(material)

    def build_state(self, accounts: int = 12, agents: int = 4, objects: int = 4) -> dict[str, Any]:
        generator = random.Random(self.seed ^ 0x5EED)
        state = empty_state()
        for index in range(accounts):
            address = f"acct:{index:02d}"
            state["accounts"][address] = {"balance": generator.randint(1_000, 50_000) * 1_000_000}
            state["sequences"][address] = 0
        for index in range(agents):
            address = f"agent:{index:02d}"
            state["accounts"][address] = {"balance": 100_000_000}
            state["sequences"][address] = 0
        vault = "vault:treasury"
        state["accounts"][vault] = {"balance": 0}
        state["sequences"][vault] = 0
        state["capabilities"]["cap:main"] = {
            "vault": vault,
            "owner": "acct:00",
            "agent": "agent:00",
            "budget_total": 5_000_000_000,
            "budget_spent": 0,
            "expires_at": 10_000_000_000,
            "nonce_min": 0,
            "nonce_max": 10_000,
            "allowed_recipients": ["acct:01", "acct:02", "acct:03"],
            "revoked": False,
            "nonces": [],
        }
        state["capabilities"]["cap:contended"] = {
            "vault": vault,
            "owner": "acct:00",
            "agent": "agent:01",
            "budget_total": 900_000_000,
            "budget_spent": 0,
            "expires_at": 10_000_000_000,
            "nonce_min": 0,
            "nonce_max": 10_000,
            "allowed_recipients": ["acct:01", "acct:02"],
            "revoked": False,
            "nonces": [],
        }
        state["capabilities"]["cap:expired"] = {
            "vault": vault,
            "owner": "acct:00",
            "agent": "agent:02",
            "budget_total": 1_000_000_000,
            "budget_spent": 0,
            "expires_at": 1_000,
            "nonce_min": 0,
            "nonce_max": 10,
            "allowed_recipients": ["acct:01"],
            "revoked": False,
            "nonces": [],
        }
        for index in range(objects):
            state["objects"][f"obj:{index:02d}"] = {"value": generator.randint(0, 500)}
        return state

    def build(self, profile: str, size: int = 8) -> Workload:
        if profile not in PROFILES:
            raise ValidationError(f"profile: expected one of {PROFILES}")
        # Fund the treasury so vault payments can settle.
        base = self.build_state()
        base["accounts"]["vault:treasury"]["balance"] = 100_000_000_000
        generator = random.Random(self.seed ^ int(digest_hex(profile)[:8], 16))
        sequences: dict[str, int] = {address: value for address, value in base["sequences"].items()}
        builders = {
            "independent_transfers": self._independent_transfers,
            "shared_budget_contention": self._shared_budget_contention,
            "hot_object_updates": self._hot_object_updates,
            "read_heavy_queries": self._read_heavy_queries,
            "policy_violation_traps": self._policy_violation_traps,
        }
        transactions = builders[profile](generator, size, sequences)
        return Workload(
            profile=profile,
            seed=self.seed,
            state=snapshot_state(base),
            transactions=tuple(transactions),
        )

    @staticmethod
    def _emit_batch(transactions: list[Mapping[str, Any]], sequences: dict[str, int]) -> None:
        for transaction in transactions:
            sequences[transaction["sender"]] = transaction["sequence_number"] + 1

    def _independent_transfers(
        self, generator: random.Random, size: int, sequences: dict[str, int]
    ) -> list[Mapping[str, Any]]:
        transactions: list[Mapping[str, Any]] = []
        for index in range(size):
            sender = f"acct:{index % 6:02d}"
            recipient = f"acct:{(index + 6) % 12:02d}"
            transactions.append(
                {
                    "sender": sender,
                    "sequence_number": sequences[sender],
                    "payload": {
                        "kind": "transfer",
                        "to": recipient,
                        "amount": generator.randint(1, 50) * 1_000_000,
                    },
                }
            )
            sequences[sender] += 1
        return transactions

    def _shared_budget_contention(
        self, generator: random.Random, size: int, sequences: dict[str, int]
    ) -> list[Mapping[str, Any]]:
        transactions: list[Mapping[str, Any]] = []
        for index in range(size):
            sender = "agent:00" if index % 2 == 0 else "agent:01"
            capability = "cap:main" if sender == "agent:00" else "cap:contended"
            transactions.append(
                {
                    "sender": sender,
                    "sequence_number": sequences[sender],
                    "payload": {
                        "kind": "vault_pay",
                        "capability": capability,
                        "nonce": index,
                        "to": f"acct:{1 + index % 2:02d}",
                        "amount": generator.randint(20, 60) * 1_000_000,
                        "statement": f"batch-{index}",
                    },
                }
            )
            sequences[sender] += 1
        return transactions

    def _hot_object_updates(
        self, generator: random.Random, size: int, sequences: dict[str, int]
    ) -> list[Mapping[str, Any]]:
        transactions: list[Mapping[str, Any]] = []
        for index in range(size):
            sender = f"agent:{index % 4:02d}"
            transactions.append(
                {
                    "sender": sender,
                    "sequence_number": sequences[sender],
                    "payload": {
                        "kind": "hot_update",
                        "object": "obj:00" if index % 3 else "obj:01",
                        "delta": generator.randint(-5, 9),
                    },
                }
            )
            sequences[sender] += 1
        return transactions

    def _read_heavy_queries(
        self, generator: random.Random, size: int, sequences: dict[str, int]
    ) -> list[Mapping[str, Any]]:
        transactions: list[Mapping[str, Any]] = []
        for index in range(size):
            sender = f"agent:{index % 4:02d}"
            target = f"accounts/acct:{generator.randrange(0, 12):02d}/balance"
            transactions.append(
                {
                    "sender": sender,
                    "sequence_number": sequences[sender],
                    "payload": {"kind": "read", "key": target},
                }
            )
            sequences[sender] += 1
        return transactions

    def _policy_violation_traps(
        self, generator: random.Random, size: int, sequences: dict[str, int]
    ) -> list[Mapping[str, Any]]:
        traps: list[Mapping[str, Any]] = []
        patterns = ("not_allowed", "expired", "replay", "over_budget", "wrong_agent")
        for index in range(size):
            pattern = patterns[index % len(patterns)]
            if pattern == "not_allowed":
                sender, capability, recipient, amount, nonce = "agent:00", "cap:main", "acct:09", 1_000_000, index
            elif pattern == "expired":
                sender, capability, recipient, amount, nonce = "agent:02", "cap:expired", "acct:01", 1_000_000, index
            elif pattern == "replay":
                sender, capability, recipient, amount, nonce = "agent:00", "cap:main", "acct:01", 1_000_000, 0
            elif pattern == "over_budget":
                sender, capability, recipient, amount, nonce = "agent:01", "cap:contended", "acct:01", 5_000_000_000, index
            else:
                sender, capability, recipient, amount, nonce = "agent:03", "cap:main", "acct:01", 1_000_000, index
            traps.append(
                {
                    "sender": sender,
                    "sequence_number": sequences[sender],
                    "payload": {
                        "kind": "vault_pay",
                        "capability": capability,
                        "nonce": nonce,
                        "to": recipient,
                        "amount": amount,
                        "statement": f"trap-{pattern}",
                    },
                }
            )
            sequences[sender] += 1
        return traps


# -- verification ----------------------------------------------------------


@dataclass(frozen=True, slots=True)
class VerificationOutcome:
    accepted: bool
    mismatches: tuple[str, ...]
    expected_digest: str | None
    observed_digest: str
    replay_ms: int = 0

    @property
    def correctness(self) -> int:
        return 1 if self.accepted else 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "mismatches": list(self.mismatches),
            "expected_digest": self.expected_digest,
            "observed_digest": self.observed_digest,
            "replay_ms": self.replay_ms,
        }


@dataclass(frozen=True, slots=True)
class BatchScore:
    hotkey: str
    profile: str
    manifest_digest: str
    correctness: int
    deadline_compliance: int
    latency_ms: int
    utility: float
    outcome: VerificationOutcome
    claimed_latency_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "hotkey": self.hotkey,
            "profile": self.profile,
            "manifest_digest": self.manifest_digest,
            "correctness": self.correctness,
            "deadline_compliance": self.deadline_compliance,
            "latency_ms": self.latency_ms,
            "claimed_latency_ms": self.claimed_latency_ms,
            "utility": self.utility,
        }


def bounded_latency_utility(
    correctness: int,
    latency_ms: int,
    *,
    tau_ms: int = DEFAULT_TAU_MS,
    deadline_ms: int = DEFAULT_DEADLINE_MS,
) -> float:
    """u = C * D * (tau / (tau + L)).

    A negative latency is treated as zero so a malformed measurement cannot
    inflate a score above the maximum, and a non positive tau is rejected.
    """

    if tau_ms <= 0:
        raise ValidationError("tau_ms: must be positive")
    if deadline_ms < 0:
        raise ValidationError("deadline_ms: must not be negative")
    if correctness <= 0:
        return 0.0
    if latency_ms > deadline_ms:
        return 0.0
    bounded = max(0, int(latency_ms))
    return tau_ms / (tau_ms + bounded)


class Validator:
    def __init__(
        self,
        archive: ContentAddressedArchive,
        *,
        executor: ReferenceExecutor | None = None,
        tau_ms: int = DEFAULT_TAU_MS,
        deadline_ms: int = DEFAULT_DEADLINE_MS,
        hotkey: str = "validator:local",
    ) -> None:
        self.archive = archive
        self.executor = executor or ReferenceExecutor()
        self.tau_ms = tau_ms
        self.deadline_ms = deadline_ms
        self.hotkey = hotkey
        self._verified: dict[str, int] = {}
        self._pending_commitments: dict[str, WeightsCommit] = {}

    # -- verification -------------------------------------------------------

    def verify(
        self,
        signed: SignedReceipt,
        manifest: InputManifest,
        state: Mapping[str, Any] | None = None,
    ) -> VerificationOutcome:
        observed = signed.receipt.digest
        mismatches: list[str] = []

        if manifest.digest != signed.input_digest:
            mismatches.append(
                f"input digest: manifest is {manifest.digest} while the receipt claims {signed.input_digest}"
            )
        if signed.receipt.manifest_digest != manifest.digest:
            mismatches.append("receipt manifest digest does not match the batch under review")
        if not signed.verify(expected_input=manifest.digest):
            mismatches.append("hotkey attestation does not verify over the input and output digests")
        if signed.output_digest != signed.receipt.digest:
            mismatches.append("output digest does not match the receipt commitment")

        if signed.receipt.parent_state_root != manifest.parent_state_root:
            mismatches.append("receipt parent state root does not match the requested manifest")
        if mismatches:
            return VerificationOutcome(False, tuple(mismatches), None, observed)

        # A validator without the right replay inputs cannot grade a miner.
        try:
            authoritative = snapshot_state(state) if state is not None else self.archive.get_state(manifest.parent_state_root)
            actual_root = state_root(authoritative)
        except (KeyError, OSError, RanvierError, ValueError, TypeError, AttributeError) as exc:
            raise ValidatorError(f"validator: cannot load parent state {manifest.parent_state_root}: {exc}") from exc
        if actual_root != manifest.parent_state_root:
            raise ValidatorError(f"validator: parent state hashes to {actual_root}, expected {manifest.parent_state_root}")

        started = time.perf_counter()
        try:
            replay = self.executor.execute(manifest, authoritative, mode="sequential_only")
        except (RanvierError, ValueError, TypeError, KeyError) as exc:
            raise ValidatorError(f"validator: cannot replay manifest {manifest.digest}: {exc}") from exc
        replay_ms = int(round((time.perf_counter() - started) * 1000))

        mismatches.extend(self._compare(replay.receipt, signed.receipt))
        if not mismatches and replay.receipt.digest != observed:
            mismatches.append("replayed receipt commitment differs from the miner commitment")
        accepted = not mismatches
        if accepted:
            self._verified[manifest.digest] = 1
        return VerificationOutcome(
            accepted=accepted,
            mismatches=tuple(mismatches),
            expected_digest=replay.receipt.digest,
            observed_digest=observed,
            replay_ms=replay_ms,
        )

    @staticmethod
    def _compare(expected: ResultReceipt, observed: ResultReceipt) -> list[str]:
        mismatches: list[str] = []
        if expected.mode != observed.mode:
            # A miner may report its internal mode; semantics must still match.
            pass
        if len(expected.transactions) != len(observed.transactions):
            mismatches.append(
                f"transaction count: expected {len(expected.transactions)}, observed {len(observed.transactions)}"
            )
            return mismatches
        for left, right in zip(expected.transactions, observed.transactions):
            if left.index != right.index:
                mismatches.append(f"index {left.index}: observed index {right.index}")
                continue
            if left.status != right.status:
                mismatches.append(f"index {left.index}: status expected {left.status}, observed {right.status}")
            if left.abort_code != right.abort_code:
                mismatches.append(
                    f"index {left.index}: abort code expected {left.abort_code}, observed {right.abort_code}"
                )
            if left.gas_used != right.gas_used:
                mismatches.append(f"index {left.index}: gas expected {left.gas_used}, observed {right.gas_used}")
            if left.sequence_number != right.sequence_number:
                mismatches.append(
                    f"index {left.index}: sequence expected {left.sequence_number}, "
                    f"observed {right.sequence_number}"
                )
            if [write.to_dict() for write in left.writes] != [write.to_dict() for write in right.writes]:
                mismatches.append(f"index {left.index}: state writes differ")
            if [event.to_dict() for event in left.events] != [event.to_dict() for event in right.events]:
                mismatches.append(f"index {left.index}: events differ")
        if expected.total_gas_used != observed.total_gas_used:
            mismatches.append(
                f"total gas expected {expected.total_gas_used}, observed {observed.total_gas_used}"
            )
        if expected.final_state_root != observed.final_state_root:
            mismatches.append(
                "final state root expected "
                f"{expected.final_state_root}, observed {observed.final_state_root}"
            )
        return mismatches

    # -- scoring ------------------------------------------------------------

    def score(
        self,
        outcome: VerificationOutcome,
        latency_ms: int,
        *,
        hotkey: str,
        profile: str,
        manifest_digest: str,
        claimed_latency_ms: int = 0,
    ) -> BatchScore:
        deadline_compliance = 1 if latency_ms <= self.deadline_ms else 0
        utility = bounded_latency_utility(
            outcome.correctness,
            latency_ms,
            tau_ms=self.tau_ms,
            deadline_ms=self.deadline_ms,
        )
        return BatchScore(
            hotkey=hotkey,
            profile=profile,
            manifest_digest=manifest_digest,
            correctness=outcome.correctness,
            deadline_compliance=deadline_compliance,
            latency_ms=max(0, int(latency_ms)),
            utility=utility,
            outcome=outcome,
            claimed_latency_ms=max(0, int(claimed_latency_ms)),
        )

    def evaluate(
        self,
        signed: SignedReceipt,
        manifest: InputManifest,
        *,
        profile: str = "unknown",
        latency_ms: int,
        state: Mapping[str, Any] | None = None,
    ) -> BatchScore:
        """Score a receipt with a latency the validator measured itself.

        ``latency_ms`` is required because the value inside the signed receipt is a
        claim by the miner. Reading it here would let a miner score itself, since the
        receipt is the only part of the exchange the miner controls end to end.
        """

        if type(latency_ms) is not int or latency_ms < 0:
            raise ValidationError(
                "validator: latency_ms must be measured by the validator over the request"
            )
        outcome = self.verify(signed, manifest, state)
        return self.score(
            outcome,
            latency_ms,
            hotkey=signed.hotkey,
            profile=profile,
            manifest_digest=manifest.digest,
            claimed_latency_ms=signed.latency_ms,
        )

    # -- weights ------------------------------------------------------------

    def commit_weights(self, weights: Mapping[str, float], salt: bytes | None = None) -> "WeightsCommit":
        normalized = self.normalize_weights(weights)
        salt = salt or hashlib.sha256(b"ranvier-salt" + canonical_json(normalized)).digest()
        commitment = sha256_hex(
            b"ranvier/v1/weights-commitment" + salt + canonical_json(normalized)
        )
        record = WeightsCommit(salt=salt.hex(), commitment=commitment, weights=normalized)
        self._pending_commitments[commitment] = record
        return record

    def reveal_weights(self, commitment: str) -> dict[str, Any]:
        record = self._pending_commitments.get(commitment)
        if record is None:
            raise ValidatorError(f"validator: no pending commitment {commitment}")
        recomputed = sha256_hex(
            b"ranvier/v1/weights-commitment" + bytes.fromhex(record.salt) + canonical_json(record.weights)
        )
        if recomputed != commitment:
            raise ValidatorError("validator: commitment does not match the revealed weights")
        return {"salt": record.salt, "weights": record.weights, "commitment": commitment}

    @staticmethod
    def normalize_weights(weights: Mapping[str, float]) -> dict[str, int]:
        if not weights:
            return {}
        cleaned: dict[str, int] = {}
        for hotkey, value in weights.items():
            if value < 0:
                raise ValidationError(f"weights[{hotkey}]: negative weight")
            cleaned[hotkey] = int(round(value * U16_MAX))
        total = sum(cleaned.values())
        if total == 0:
            return {hotkey: 0 for hotkey in cleaned}
        # Scale to a u16 vector that sums to U16_MAX, matching Subtensor weight limits.
        scaled = {hotkey: max(0, int(value * U16_MAX // total)) for hotkey, value in cleaned.items()}
        remainder = U16_MAX - sum(scaled.values())
        if remainder:
            largest = max(scaled, key=lambda key: cleaned[key])
            scaled[largest] += remainder
        return scaled

    def submit_weights(self, client: "SubtensorWeightClient", netuid: int, weights: Mapping[str, float]) -> "WeightsCommit":
        commit = self.commit_weights(weights)
        client.submit_commitment(netuid, commit.commitment)
        client.submit_reveal(netuid, commit.salt, commit.weights)
        return commit


@dataclass(frozen=True, slots=True)
class WeightsCommit:
    salt: str
    commitment: str
    weights: Mapping[str, int]


class SubtensorWeightClient(Protocol):
    def submit_commitment(self, netuid: int, commitment: str) -> str:
        ...

    def submit_reveal(self, netuid: int, salt: str, weights: Mapping[str, int]) -> str:
        ...


class MockSubtensorClient:
    """Records commit and reveal extrinsics for tests and dry runs."""

    def __init__(self) -> None:
        self.commitments: list[tuple[int, str]] = []
        self.reveals: list[tuple[int, str, dict[str, int]]] = []
        self.checkpoints: list[tuple[int, str]] = []

    def submit_commitment(self, netuid: int, commitment: str) -> str:
        self.commitments.append((netuid, commitment))
        return f"mock-commit-{len(self.commitments)}"

    def submit_reveal(self, netuid: int, salt: str, weights: Mapping[str, int]) -> str:
        self.reveals.append((netuid, salt, dict(weights)))
        return f"mock-reveal-{len(self.reveals)}"

    def set_commitment(self, netuid: int, payload: str) -> str:
        self.checkpoints.append((netuid, payload))
        return f"mock-checkpoint-{len(self.checkpoints)}"


class CheckpointPublisher:
    """Publishes verified batch digests through Subtensor native commitments."""

    def __init__(
        self,
        archive: ContentAddressedArchive,
        client: Any,
        *,
        netuid: int = 1,
        validator_hotkey: str = "validator:local",
    ) -> None:
        self.archive = archive
        self.client = client
        self.netuid = netuid
        self.validator_hotkey = validator_hotkey

    def build(
        self,
        scores: Sequence[BatchScore],
        *,
        epoch: int,
        height: int,
        parent_checkpoint: str = ZERO_DIGEST,
    ) -> CheckpointManifest:
        entries = []
        for score in scores:
            if not score.outcome.accepted:
                continue
            entries.append(
                CheckpointEntry(
                    manifest_digest=score.manifest_digest,
                    result_digest=score.outcome.observed_digest,
                    miner_hotkey=score.hotkey,
                    validator_hotkey=self.validator_hotkey,
                    score_micro=int(round(score.utility * 1_000_000)),
                    final_state_root=self.archive.get_receipt(score.outcome.observed_digest).final_state_root
                    if self.archive.has(score.outcome.observed_digest)
                    else ZERO_DIGEST,
                )
            )
        state_root_value = ZERO_DIGEST
        for entry in reversed(entries):
            if entry.final_state_root != ZERO_DIGEST:
                state_root_value = entry.final_state_root
                break
        return CheckpointManifest(
            netuid=self.netuid,
            epoch=epoch,
            height=height,
            parent_checkpoint=parent_checkpoint,
            state_root=state_root_value,
            entries=tuple(entries),
            total_transactions=sum(
                len(self._manifest(entry.manifest_digest).transactions) for entry in entries
            ),
        )

    def _manifest(self, digest: str) -> InputManifest:
        return self.archive.get_manifest(digest)

    def publish(
        self,
        scores: Sequence[BatchScore],
        *,
        epoch: int,
        height: int,
        parent_checkpoint: str = ZERO_DIGEST,
    ) -> tuple[CheckpointManifest, str]:
        checkpoint = self.build(scores, epoch=epoch, height=height, parent_checkpoint=parent_checkpoint)
        self.archive.put_checkpoint(checkpoint)
        payload = checkpoint.commitment_bytes().hex()
        extrinsic = self.client.set_commitment(self.netuid, payload)
        return checkpoint, extrinsic
