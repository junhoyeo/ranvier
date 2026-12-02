"""Coordinator: ordering, immutable manifests, idempotent submission, canonical head.

The coordinator is the only component allowed to fix transaction order and advance
the canonical head. Every manifest is content addressed, so a miner can only earn
credit for executing exactly the batch the coordinator published.

Commit protocol for one batch:

1. Resolve the idempotency key. A retry with the same key and the same manifest
   returns the stored receipt. A retry with the same key but a different manifest
   raises :class:`ConflictError`.
2. Load the parent state snapshot by its content address and verify the head.
3. Execute through the configured worker and check the receipt binding.
4. Re-apply the receipt writes locally and require the resulting state root to
   equal the root the worker committed to.
5. Archive the state, the receipt, then atomically replace the canonical head,
   then record the idempotency entry.

The archive's POSIX writer lock covers initialization and submission. The head
identifies a receipt, which identifies its manifest. Persist both before publishing
the head. Before advancing again, reconstruct any missing request entry from
these identities, even when the state root did not change. This reference service
requires a local POSIX filesystem. A hung writer blocks later submissions until
it exits; never remove the lock file to bypass a live writer.
"""

from __future__ import annotations

import fcntl
import json
import os
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

from .archive import ContentAddressedArchive
from .models import (
    BlockContext,
    ConflictError,
    GasParameters,
    IdempotencyKey,
    InputManifest,
    PolicyModuleDescriptor,
    RanvierError,
    ResultReceipt,
    Transaction,
    ValidationError,
    VmDescriptor,
    ZERO_DIGEST,
    canonical_json,
)
from .state import (
    ReferenceExecutor,
    apply_result_writes,
    empty_state,
    snapshot_state,
    state_root,
)
from .worker import InProcessWorker, WorkerClient

__all__ = [
    "Coordinator",
    "Head",
    "Submission",
    "StaleManifestError",
    "CoordinatorError",
    "DEFAULT_GAS_PARAMETERS",
    "DEFAULT_POLICY",
    "DEFAULT_VM",
]

DEFAULT_VM = VmDescriptor(name="ranvier-reference", version="0.1.0")
DEFAULT_POLICY = PolicyModuleDescriptor(address="0xranvier", module="payment_vault", version=1)
DEFAULT_GAS_PARAMETERS = GasParameters(max_gas_per_tx=200_000, gas_unit_price=100)


class CoordinatorError(RanvierError):
    """Raised when the coordinator cannot accept a manifest."""


class StaleManifestError(CoordinatorError):
    """Raised when a manifest was built against a state that is no longer current."""


@dataclass(frozen=True, slots=True)
class Head:
    height: int
    state_root: str
    receipt_digest: str
    parent_state_root: str
    round: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "height": self.height,
            "state_root": self.state_root,
            "receipt_digest": self.receipt_digest,
            "parent_state_root": self.parent_state_root,
            "round": self.round,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "Head":
        return cls(
            height=raw["height"],
            state_root=raw["state_root"],
            receipt_digest=raw["receipt_digest"],
            parent_state_root=raw["parent_state_root"],
            round=raw["round"],
        )


@dataclass(frozen=True, slots=True)
class Submission:
    receipt: ResultReceipt
    receipt_digest: str
    request_key: str
    replayed: bool
    committed: bool


class Coordinator:
    def __init__(
        self,
        archive: ContentAddressedArchive,
        worker: WorkerClient | None = None,
        *,
        network_domain: str = "ranvier-testnet",
        epoch: int = 0,
        vm: VmDescriptor = DEFAULT_VM,
        policy: PolicyModuleDescriptor = DEFAULT_POLICY,
        gas_parameters: GasParameters = DEFAULT_GAS_PARAMETERS,
    ) -> None:
        self.archive = archive
        self.worker = worker or InProcessWorker()
        self.network_domain = network_domain
        self.epoch = epoch
        self.vm = vm
        self.policy = policy
        self.gas_parameters = gas_parameters
        self.head_path = archive.root / "head.json"

    @contextmanager
    def _writer_lock(self) -> Iterator[None]:
        # The inode must stay stable across atomic replacements of head.json.
        with (self.archive.root / "coordinator.lock").open("a+b") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            yield

    # -- genesis and head ---------------------------------------------------

    def initialize(self, state: Mapping[str, Any] | None = None) -> Head:
        """Write the genesis state and head. Idempotent when called twice."""

        with self._writer_lock():
            if self.head_path.exists():
                return self.head
            body = snapshot_state(state or empty_state())
            root = self.archive.put_state(body)
            head = Head(height=0, state_root=root, receipt_digest=ZERO_DIGEST, parent_state_root=ZERO_DIGEST, round=0)
            self._write_head(head)
            return head

    @property
    def head(self) -> Head:
        if not self.head_path.exists():
            raise CoordinatorError("coordinator: the chain has not been initialized")
        return Head.from_dict(json.loads(self.head_path.read_text(encoding="utf-8")))

    def _write_head(self, head: Head) -> None:
        self._replace_record(self.head_path, head.to_dict())

    @staticmethod
    def _replace_record(path: Path, record: Mapping[str, Any]) -> None:
        body = canonical_json(record)
        handle, temporary = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-")
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(body)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except BaseException:
            if os.path.exists(temporary):
                os.unlink(temporary)
            raise

    # -- manifest compilation ----------------------------------------------

    def compile_manifest(
        self,
        transactions: Sequence[Mapping[str, Any] | Transaction],
        *,
        height: int,
        block_hash: str,
        timestamp_secs: int,
        round: int = 0,
        parent_state_root: str | None = None,
        gas_parameters: GasParameters | None = None,
        network_domain: str | None = None,
        epoch: int | None = None,
    ) -> InputManifest:
        """Fix the order of a batch and return the immutable manifest.

        Order is positional. A caller that supplies an explicit index receives an
        error when the index does not match the position, because silently
        renumbering would break the link between the caller intent and the
        committed order.
        """

        head = self.head
        ordered: list[Transaction] = []
        for position, item in enumerate(transactions):
            if isinstance(item, Transaction):
                if item.index != position:
                    raise ValidationError(
                        f"transactions: position {position} carries index {item.index}; "
                        "the coordinator assigns order positionally"
                    )
                ordered.append(item)
                continue
            if not isinstance(item, Mapping):
                raise ValidationError(f"transactions[{position}]: expected a mapping or Transaction")
            raw = dict(item)
            supplied_index = raw.pop("index", position)
            if supplied_index != position:
                raise ValidationError(
                    f"transactions[{position}]: supplied index {supplied_index} does not match position {position}"
                )
            ordered.append(
                Transaction(
                    index=position,
                    sender=raw.get("sender", ""),
                    sequence_number=raw.get("sequence_number", 0),
                    payload=raw.get("payload", {}),
                )
            )

        manifest = InputManifest(
            network_domain=network_domain or self.network_domain,
            epoch=self.epoch if epoch is None else epoch,
            round=round,
            parent_state_root=parent_state_root or head.state_root,
            gas_parameters=gas_parameters or self.gas_parameters,
            vm=self.vm,
            policy_module=self.policy,
            block_context=BlockContext(height=height, hash=block_hash, timestamp_secs=timestamp_secs),
            transactions=tuple(ordered),
        )
        self.archive.put_manifest(manifest)
        return manifest

    # -- submission ---------------------------------------------------------

    def request_key(self, manifest: InputManifest) -> IdempotencyKey:
        return IdempotencyKey.from_manifest(manifest)

    def _idempotency_path(self, key: str) -> Path:
        return self.archive.root / "idempotency" / f"{key}.json"

    def _read_idempotency(self, key: str) -> dict[str, Any] | None:
        path = self._idempotency_path(key)
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def _write_idempotency(self, key: str, record: Mapping[str, Any]) -> None:
        directory = self.archive.root / "idempotency"
        directory.mkdir(parents=True, exist_ok=True)
        self._replace_record(self._idempotency_path(key), record)

    def submit(self, manifest: InputManifest, *, mode: str = "sequential_only") -> Submission:
        with self._writer_lock():
            return self._submit_locked(manifest, mode=mode)

    def _submit_locked(self, manifest: InputManifest, *, mode: str) -> Submission:
        head = self.head
        self._recover_request_index(head, manifest)
        key = self.request_key(manifest)
        record = self._read_idempotency(key.key)

        if record is not None:
            if record["manifest_digest"] != manifest.digest:
                raise ConflictError(
                    "coordinator: request key "
                    f"{key.key} was already used for manifest {record['manifest_digest']}, "
                    f"which differs from {manifest.digest}"
                )
            receipt = self.archive.get_receipt(record["receipt_digest"])
            return Submission(
                receipt=receipt,
                receipt_digest=record["receipt_digest"],
                request_key=key.key,
                replayed=True,
                committed=True,
            )

        if manifest.parent_state_root != head.state_root:
            raise StaleManifestError(
                f"coordinator: manifest parent state {manifest.parent_state_root} "
                f"is not the current head state {head.state_root}"
            )
        if manifest.epoch != self.epoch:
            raise CoordinatorError(
                f"coordinator: manifest epoch {manifest.epoch} does not match the active epoch {self.epoch}"
            )

        state = self.archive.get_state(manifest.parent_state_root)
        receipt = self.worker.execute(manifest, state, mode=mode)
        new_state = self._verified_state(manifest, state, receipt)

        self.archive.put_manifest(manifest)
        receipt_digest = self.archive.put_receipt(receipt)
        self.archive.put_state(new_state)

        new_head = Head(
            height=head.height + 1,
            state_root=receipt.final_state_root,
            receipt_digest=receipt_digest,
            parent_state_root=head.state_root,
            round=manifest.round,
        )
        self._write_head(new_head)
        self._write_idempotency(
            key.key,
            {
                "key": key.key,
                "manifest_digest": manifest.digest,
                "receipt_digest": receipt_digest,
                "resulting_state_root": receipt.final_state_root,
                "height_after": new_head.height,
            },
        )
        return Submission(
            receipt=receipt,
            receipt_digest=receipt_digest,
            request_key=key.key,
            replayed=False,
            committed=True,
        )

    def _recover_request_index(self, head: Head, incoming: InputManifest) -> None:
        if head.height == 0:
            return
        receipt = self.archive.get_receipt(head.receipt_digest)
        if receipt.manifest_digest == incoming.digest:
            manifest = incoming
        elif self.archive.has(receipt.manifest_digest):
            manifest = self.archive.get_manifest(receipt.manifest_digest)
        else:
            # Legacy direct submits did not always archive the manifest. An
            # intact request entry is sufficient; do not guess a missing key.
            for path in (self.archive.root / "idempotency").glob("*.json"):
                entry = json.loads(path.read_bytes())
                if (entry.get("key") == path.stem and entry.get("manifest_digest") == receipt.manifest_digest
                        and entry.get("receipt_digest") == head.receipt_digest):
                    return
            raise CoordinatorError("coordinator: retry the last committed manifest to repair its request entry")
        key = self.request_key(manifest).key
        if self._read_idempotency(key) is None:
            self._write_idempotency(key, {
                "key": key, "manifest_digest": manifest.digest, "receipt_digest": head.receipt_digest,
                "resulting_state_root": head.state_root, "height_after": head.height, "recovered": True,
            })

    def _verified_state(self, manifest: InputManifest, state: Mapping[str, Any], receipt: ResultReceipt) -> dict[str, Any]:
        self._check_receipt(manifest, receipt)

        new_state = apply_result_writes(state, receipt.transactions)
        computed_root = state_root(new_state)
        if computed_root != receipt.final_state_root:
            raise CoordinatorError(
                "coordinator: the receipt writes hash to "
                f"{computed_root} instead of the committed final state root {receipt.final_state_root}"
            )
        return new_state

    def _check_receipt(self, manifest: InputManifest, receipt: ResultReceipt) -> None:
        if receipt.manifest_digest != manifest.digest:
            raise CoordinatorError("coordinator: worker returned a receipt for a different manifest")
        if receipt.parent_state_root != manifest.parent_state_root:
            raise CoordinatorError("coordinator: worker receipt does not carry the manifest parent state root")
        if len(receipt.transactions) != len(manifest.transactions):
            raise CoordinatorError("coordinator: worker receipt does not cover every transaction")

    # -- coordinator only serial baseline ----------------------------------

    def run_baseline(self, manifest: InputManifest) -> ResultReceipt:
        """Execute the batch serially without the miner layer, for benchmarking."""

        state = self.archive.get_state(manifest.parent_state_root)
        executor = ReferenceExecutor()
        return executor.execute(manifest, state, mode="sequential_only").receipt

    def state(self) -> dict[str, Any]:
        return self.archive.get_state(self.head.state_root)
