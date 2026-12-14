"""Immutable protocol models, canonical encoding, and byte level commitments.

Every artifact that crosses a trust boundary in Ranvier (input manifests, result
receipts, checkpoint manifests) is encoded with one canonical JSON profile so that
the SHA-256 commitment computed by a Python orchestrator, a Rust execution worker,
or any independent auditor is byte identical.

Canonical profile:

* Object keys are unique. For commitments they are sorted by Unicode code point and serialized with no whitespace.
* Values are restricted to null, booleans, integers, strings, arrays, and objects.
  Floating point numbers and raw byte strings are rejected, because their textual
  representation is not stable across languages.
* Integers must fit in the IEEE-754 safe range (absolute value at most 2**53 - 1),
  which every JSON implementation in the stack can represent exactly.
* Strings are UTF-8 encoded without ASCII escaping.

The canonical encoding never includes transport metadata. Execution latency and
resource metrics live in a ``metrics`` object that is excluded from the receipt
commitment so that a miner and a validator can agree on the digest while measuring
speed independently.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

__all__ = [
    "MAX_SAFE_INTEGER",
    "RanvierError",
    "CanonicalizationError",
    "ValidationError",
    "IntegrityError",
    "ConflictError",
    "ExecutionDivergenceError",
    "frozendict",
    "canonical_json",
    "parse_reference_json",
    "digest_hex",
    "sha256_hex",
    "GasParameters",
    "VmDescriptor",
    "PolicyModuleDescriptor",
    "BlockContext",
    "Transaction",
    "InputManifest",
    "StateWrite",
    "EventRecord",
    "TransactionResult",
    "ResultReceipt",
    "CheckpointEntry",
    "CheckpointManifest",
    "IdempotencyKey",
]


MAX_SAFE_INTEGER = 2**53 - 1
_SAFE_INTEGER_DIGITS = len(str(MAX_SAFE_INTEGER))
HEX_DIGEST_LENGTH = 64
ZERO_DIGEST = "0" * HEX_DIGEST_LENGTH


class RanvierError(Exception):
    """Base class for every error raised by the Ranvier package."""


class CanonicalizationError(RanvierError):
    """Raised when a value cannot be encoded deterministically."""


class ValidationError(RanvierError):
    """Raised when a model violates a structural or range invariant."""


class IntegrityError(RanvierError):
    """Raised when stored content does not match its content address."""


class ConflictError(RanvierError):
    """Raised when one idempotency key is reused for a different payload."""


class ExecutionDivergenceError(RanvierError):
    """Raised when sequential and parallel execution disagree."""


class frozendict(dict):
    """A read only mapping used for nested payloads inside frozen models."""

    def _immutable(self, *args: Any, **kwargs: Any) -> None:
        raise TypeError("frozendict is immutable")

    __setitem__ = _immutable
    __delitem__ = _immutable
    __ior__ = _immutable
    clear = _immutable
    pop = _immutable
    popitem = _immutable
    setdefault = _immutable
    update = _immutable

    def __hash__(self) -> int:  # type: ignore[override]
        return hash(tuple(sorted(self.items(), key=lambda item: item[0])))


def _freeze(value: Any, path: str = "$") -> Any:
    if isinstance(value, frozendict):
        return value
    if isinstance(value, Mapping):
        return frozendict({str(key): _freeze(item, f"{path}.{key}") for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item, f"{path}[{index}]") for index, item in enumerate(value))
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _check_utf8(text: str, path: str) -> None:
    if not text.isascii():
        try:
            text.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CanonicalizationError(f"{path}: string is not valid UTF-8") from exc


def _canonicalize(value: Any, path: str = "$") -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value > MAX_SAFE_INTEGER or value < -MAX_SAFE_INTEGER:
            raise CanonicalizationError(f"{path}: integer exceeds the safe JSON range")
        return value
    if isinstance(value, float):
        raise CanonicalizationError(
            f"{path}: floating point values are not canonical; use integers with an explicit unit"
        )
    if isinstance(value, str):
        _check_utf8(value, path)
        return value
    if isinstance(value, (bytes, bytearray)):
        raise CanonicalizationError(f"{path}: bytes must be hex encoded before hashing")
    if isinstance(value, Mapping):
        encoded: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(f"{path}: object keys must be strings")
            if not key.isascii():
                _check_utf8(key, f"{path} (object key)")
            encoded[key] = _canonicalize(item, f"{path}.{key}")
        return encoded
    if isinstance(value, (list, tuple)):
        return [_canonicalize(item, f"{path}[{index}]") for index, item in enumerate(value)]
    raise CanonicalizationError(f"{path}: unsupported type {type(value).__name__}")


def canonical_json(value: Any) -> bytes:
    """Encode a value with the Ranvier canonical JSON profile."""

    return json.dumps(
        _canonicalize(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _parse_wire_integer(token: str) -> int:
    # Reject tokens that cannot fit before converting to a Python integer.
    if len(token) <= _SAFE_INTEGER_DIGITS + token.startswith("-"):
        number = int(token)
        if -MAX_SAFE_INTEGER <= number <= MAX_SAFE_INTEGER:
            return number
    raise CanonicalizationError("JSON integer exceeds the safe range")


def _reject_noninteger(_token: str) -> Any:
    raise CanonicalizationError("JSON numbers must be integers in the reference profile")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise CanonicalizationError("duplicate JSON object key")
        result[key] = value
    return result


def _check_wire_strings(value: Any) -> None:
    # json.loads accepts isolated UTF-16 surrogate escapes. Check decoded strings
    # in place, including names, without copying the whole parsed document.
    if isinstance(value, str):
        _check_utf8(value, "JSON")
    elif isinstance(value, list):
        for item in value:
            _check_wire_strings(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_utf8(key, "JSON object key")
            _check_wire_strings(item)


def parse_reference_json(data: bytes | str) -> Any:
    """Decode one reference JSON value. Whitespace and member order need not be canonical."""
    try:
        # json.loads(bytes) also accepts UTF-16/32 and strips some BOMs. The wire is UTF-8.
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        if not isinstance(text, str):
            raise CanonicalizationError("expected UTF-8 bytes or a JSON string")
        value = json.loads(
            text, object_pairs_hook=_unique_object, parse_int=_parse_wire_integer,
            parse_float=_reject_noninteger, parse_constant=_reject_noninteger,
        )
        _check_wire_strings(value)
        return value
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CanonicalizationError(f"invalid reference JSON: {exc}") from exc
    except RecursionError as exc:
        raise CanonicalizationError("reference JSON exceeds the local parser's nesting capacity") from exc


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_hex(value: Any) -> str:
    """SHA-256 over the canonical JSON encoding of a value."""

    return sha256_hex(canonical_json(value))


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValidationError(message)


def require_digest(value: Any, name: str) -> str:
    _require(isinstance(value, str) and len(value) == HEX_DIGEST_LENGTH, f"{name}: expected 64 hex characters")
    _require(all(character in "0123456789abcdef" for character in value), f"{name}: expected lowercase hex")
    return value


def _require_int(value: Any, name: str, minimum: int = 0) -> int:
    _require(isinstance(value, int) and not isinstance(value, bool), f"{name}: expected an integer")
    _require(value >= minimum, f"{name}: expected a value of at least {minimum}")
    _require(value <= MAX_SAFE_INTEGER, f"{name}: integer exceeds the safe JSON range")
    return value


def _require_str(value: Any, name: str, allow_empty: bool = False) -> str:
    _require(isinstance(value, str), f"{name}: expected a string")
    if not allow_empty:
        _require(len(value) > 0, f"{name}: expected a non empty string")
    return value


def _require_keys(raw: Mapping[str, Any], allowed: Iterable[str], where: str) -> None:
    unknown = sorted(set(raw) - set(allowed))
    _require(not unknown, f"{where}: unknown fields {unknown}")


def _require_wire_object(
    raw: Any, where: str, required: tuple[str, ...], optional: tuple[str, ...] = ()
) -> Mapping[str, Any]:
    """Check an external JSON object against its exact field set.

    A non object, a non string field name, an unknown field and a missing required
    field are all a ValidationError, never a KeyError or a TypeError.
    """

    _require(isinstance(raw, Mapping), f"{where}: expected an object")
    _require(all(isinstance(key, str) for key in raw), f"{where}: field names must be strings")
    _require_keys(raw, (*required, *optional), where)
    missing = [key for key in required if key not in raw]
    _require(not missing, f"{where}: missing fields {missing}")
    return raw


def _require_array(value: Any, name: str) -> Any:
    _require(isinstance(value, (list, tuple)), f"{name}: expected an array")
    return value


def _require_canonical_leaves(value: Any, name: str) -> None:
    """Reject values that the canonical profile cannot encode.

    Receipt decoders call this on the strings and free form JSON of a receipt (names,
    write keys and values, event types and data), so that a float, an integer outside
    the safe range, a string that is not UTF-8 or a non string mapping key fails at the
    boundary instead of when the digest is computed.
    """

    try:
        _canonicalize(value, name)
    except CanonicalizationError as exc:
        raise ValidationError(str(exc)) from exc


@dataclass(frozen=True, slots=True)
class GasParameters:
    """Gas settings fixed by the coordinator inside the immutable manifest."""

    max_gas_per_tx: int
    gas_unit_price: int

    def __post_init__(self) -> None:
        _require_int(self.max_gas_per_tx, "gas.max_gas_per_tx")
        _require_int(self.gas_unit_price, "gas.gas_unit_price")

    def to_dict(self) -> dict[str, Any]:
        return {"max_gas_per_tx": self.max_gas_per_tx, "gas_unit_price": self.gas_unit_price}

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "GasParameters":
        _require_keys(raw, ("max_gas_per_tx", "gas_unit_price"), "gas_parameters")
        return cls(max_gas_per_tx=raw["max_gas_per_tx"], gas_unit_price=raw["gas_unit_price"])


@dataclass(frozen=True, slots=True)
class VmDescriptor:
    name: str
    version: str

    def __post_init__(self) -> None:
        _require_str(self.name, "vm.name")
        _require_str(self.version, "vm.version")

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "version": self.version}

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "VmDescriptor":
        _require_keys(raw, ("name", "version"), "vm")
        return cls(name=raw["name"], version=raw["version"])


@dataclass(frozen=True, slots=True)
class PolicyModuleDescriptor:
    address: str
    module: str
    version: int

    def __post_init__(self) -> None:
        _require_str(self.address, "policy.address")
        _require_str(self.module, "policy.module")
        _require_int(self.version, "policy.version")

    def to_dict(self) -> dict[str, Any]:
        return {"address": self.address, "module": self.module, "version": self.version}

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "PolicyModuleDescriptor":
        _require_keys(raw, ("address", "module", "version"), "policy_module")
        return cls(address=raw["address"], module=raw["module"], version=raw["version"])


@dataclass(frozen=True, slots=True)
class BlockContext:
    """Canonical block context that the manifest is bound to."""

    height: int
    hash: str
    timestamp_secs: int

    def __post_init__(self) -> None:
        _require_int(self.height, "block.height")
        require_digest(self.hash, "block.hash")
        _require_int(self.timestamp_secs, "block.timestamp_secs")

    def to_dict(self) -> dict[str, Any]:
        return {"height": self.height, "hash": self.hash, "timestamp_secs": self.timestamp_secs}

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "BlockContext":
        _require_keys(raw, ("height", "hash", "timestamp_secs"), "block_context")
        return cls(height=raw["height"], hash=raw["hash"], timestamp_secs=raw["timestamp_secs"])


@dataclass(frozen=True, slots=True)
class Transaction:
    """One ordered transaction inside a manifest."""

    index: int
    sender: str
    sequence_number: int
    payload: Mapping[str, Any]

    def __post_init__(self) -> None:
        _require_int(self.index, "transaction.index")
        _require_str(self.sender, "transaction.sender")
        _require_int(self.sequence_number, "transaction.sequence_number")
        _require(isinstance(self.payload, Mapping), "transaction.payload: expected an object")
        object.__setattr__(self, "payload", _freeze(self.payload))
        _require_str(self.payload.get("kind", ""), f"transaction[{self.index}].payload.kind")

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "sender": self.sender,
            "sequence_number": self.sequence_number,
            "payload": _thaw(self.payload),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "Transaction":
        _require_keys(raw, ("index", "sender", "sequence_number", "payload"), "transaction")
        return cls(
            index=raw["index"],
            sender=raw["sender"],
            sequence_number=raw["sequence_number"],
            payload=raw["payload"],
        )

    @property
    def digest(self) -> str:
        return digest_hex(self.to_dict())


@dataclass(frozen=True, slots=True)
class InputManifest:
    """The immutable execution order that miners and validators must reproduce.

    The coordinator is the only writer. Every field is fixed before execution and
    the digest below is what a miner attests to in the hotkey signature.
    """

    network_domain: str
    epoch: int
    round: int
    parent_state_root: str
    gas_parameters: GasParameters
    vm: VmDescriptor
    policy_module: PolicyModuleDescriptor
    block_context: BlockContext
    transactions: tuple[Transaction, ...]
    version: int = 1

    def __post_init__(self) -> None:
        _require_str(self.network_domain, "network_domain")
        _require_int(self.epoch, "epoch")
        _require_int(self.round, "round")
        require_digest(self.parent_state_root, "parent_state_root")
        _require(isinstance(self.gas_parameters, GasParameters), "gas_parameters: expected GasParameters")
        _require(isinstance(self.vm, VmDescriptor), "vm: expected VmDescriptor")
        _require(isinstance(self.policy_module, PolicyModuleDescriptor), "policy_module: expected PolicyModuleDescriptor")
        _require(isinstance(self.block_context, BlockContext), "block_context: expected BlockContext")
        _require_int(self.version, "version", minimum=1)
        transactions = tuple(self.transactions)
        _require(all(isinstance(tx, Transaction) for tx in transactions), "transactions: expected Transaction instances")
        object.__setattr__(self, "transactions", transactions)
        self._validate_ordering()

    def _validate_ordering(self) -> None:
        for position, transaction in enumerate(self.transactions):
            _require(
                transaction.index == position,
                f"transactions: position {position} carries index {transaction.index}; "
                "the coordinator must renumber transactions in execution order",
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "network_domain": self.network_domain,
            "epoch": self.epoch,
            "round": self.round,
            "parent_state_root": self.parent_state_root,
            "gas_parameters": self.gas_parameters.to_dict(),
            "vm": self.vm.to_dict(),
            "policy_module": self.policy_module.to_dict(),
            "block_context": self.block_context.to_dict(),
            "transactions": [transaction.to_dict() for transaction in self.transactions],
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "InputManifest":
        _require_keys(
            raw,
            (
                "version",
                "network_domain",
                "epoch",
                "round",
                "parent_state_root",
                "gas_parameters",
                "vm",
                "policy_module",
                "block_context",
                "transactions",
            ),
            "manifest",
        )
        _require(isinstance(raw["transactions"], (list, tuple)), "transactions: expected an array")
        return cls(
            version=raw["version"],
            network_domain=raw["network_domain"],
            epoch=raw["epoch"],
            round=raw["round"],
            parent_state_root=raw["parent_state_root"],
            gas_parameters=GasParameters.from_dict(raw["gas_parameters"]),
            vm=VmDescriptor.from_dict(raw["vm"]),
            policy_module=PolicyModuleDescriptor.from_dict(raw["policy_module"]),
            block_context=BlockContext.from_dict(raw["block_context"]),
            transactions=tuple(Transaction.from_dict(item) for item in raw["transactions"]),
        )

    @property
    def digest(self) -> str:
        return digest_hex(self.to_dict())

    @property
    def transaction_digests(self) -> tuple[str, ...]:
        return tuple(transaction.digest for transaction in self.transactions)

    @property
    def transaction_root(self) -> str:
        return digest_hex({"kind": "ranvier/transaction-root/v1", "digests": list(self.transaction_digests)})

    def with_round(self, round_number: int) -> "InputManifest":
        """Return a copy bound to a new round, used for seed rotation."""

        return InputManifest(
            network_domain=self.network_domain,
            epoch=self.epoch,
            round=round_number,
            parent_state_root=self.parent_state_root,
            gas_parameters=self.gas_parameters,
            vm=self.vm,
            policy_module=self.policy_module,
            block_context=self.block_context,
            transactions=self.transactions,
            version=self.version,
        )


@dataclass(frozen=True, slots=True)
class StateWrite:
    """One write or one deletion inside a transaction result.

    ``to_dict`` emits ``{"key", "value"}`` for a write (the value may be null) and
    ``{"key", "deleted": true}`` for a deletion. ``from_dict`` also reads a write whose
    ``value`` is absent (null) and one whose ``deleted`` is absent (false). A present
    ``deleted`` must be a JSON boolean: null, numbers, strings, arrays and objects are
    rejected instead of being coerced. A deletion carries no value, so its ``value``
    is absent or null.
    """

    key: str
    value: Any = None
    deleted: bool = False

    def __post_init__(self) -> None:
        _require_str(self.key, "write.key")
        _require(isinstance(self.deleted, bool), "write.deleted: expected a boolean")
        if self.deleted:
            _require(self.value is None, "write.value: a deleted write carries no value")
        else:
            object.__setattr__(self, "value", _freeze(self.value))

    def to_dict(self) -> dict[str, Any]:
        if self.deleted:
            return {"key": self.key, "deleted": True}
        return {"key": self.key, "value": _thaw(self.value)}

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "StateWrite":
        raw = _require_wire_object(raw, "write", ("key",), ("value", "deleted"))
        _require_canonical_leaves(raw, "write")
        return cls(key=raw["key"], value=raw.get("value"), deleted=raw["deleted"] if "deleted" in raw else False)


@dataclass(frozen=True, slots=True)
class EventRecord:
    type: str
    data: Mapping[str, Any]

    def __post_init__(self) -> None:
        _require_str(self.type, "event.type")
        _require(isinstance(self.data, Mapping), "event.data: expected an object")
        object.__setattr__(self, "data", _freeze(self.data))

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, "data": _thaw(self.data)}

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "EventRecord":
        raw = _require_wire_object(raw, "event", ("type", "data"))
        _require_canonical_leaves(raw, "event")
        return cls(type=raw["type"], data=raw["data"])


STATUS_SUCCESS = "success"
STATUS_ABORT = "abort"
STATUS_DISCARD = "discard"
VALID_STATUSES = (STATUS_SUCCESS, STATUS_ABORT, STATUS_DISCARD)
MODES = ("sequential_only", "parallel_only", "both_comparison")
RECEIPT_VERSION = 1


@dataclass(frozen=True, slots=True)
class TransactionResult:
    index: int
    status: str
    abort_code: int | None
    gas_used: int
    sequence_number: int
    writes: tuple[StateWrite, ...]
    events: tuple[EventRecord, ...]

    def __post_init__(self) -> None:
        _require_int(self.index, "result.index")
        _require(self.status in VALID_STATUSES, f"result.status: expected one of {VALID_STATUSES}")
        if self.status == STATUS_SUCCESS:
            _require(self.abort_code is None, "result.abort_code: a successful transaction carries no abort code")
        else:
            _require_int(self.abort_code or 0, "result.abort_code", minimum=1)
        _require_int(self.gas_used, "result.gas_used")
        _require_int(self.sequence_number, "result.sequence_number")
        object.__setattr__(self, "writes", tuple(self.writes))
        object.__setattr__(self, "events", tuple(self.events))
        _require(all(isinstance(write, StateWrite) for write in self.writes), "result.writes: expected StateWrite")
        _require(all(isinstance(event, EventRecord) for event in self.events), "result.events: expected EventRecord")

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "status": self.status,
            "abort_code": self.abort_code,
            "gas_used": self.gas_used,
            "sequence_number": self.sequence_number,
            "writes": [write.to_dict() for write in self.writes],
            "events": [event.to_dict() for event in self.events],
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "TransactionResult":
        raw = _require_wire_object(
            raw,
            "transaction_result",
            ("index", "status", "abort_code", "gas_used", "sequence_number", "writes", "events"),
        )
        return cls(
            index=raw["index"],
            status=raw["status"],
            abort_code=raw["abort_code"],
            gas_used=raw["gas_used"],
            sequence_number=raw["sequence_number"],
            writes=tuple(StateWrite.from_dict(item) for item in _require_array(raw["writes"], "result.writes")),
            events=tuple(EventRecord.from_dict(item) for item in _require_array(raw["events"], "result.events")),
        )


@dataclass(frozen=True, slots=True)
class ResultReceipt:
    """Semantic execution output. ``metrics`` is excluded from the commitment.

    Wire contract of the committed v1 form, enforced by ``from_dict``:

    * The object has exactly these required fields: ``version``, ``manifest_digest``,
      ``parent_state_root``, ``final_state_root``, ``worker_name``, ``worker_version``,
      ``transactions`` and ``total_gas_used``. ``mode`` and ``metrics`` are not part of
      it. ``version`` is the JSON integer 1.
    * Digests are 64 lowercase hex characters. Names are non empty strings.
    * ``total_gas_used`` and each result's ``index``, ``gas_used`` and ``sequence_number``
      are integers in ``0..=MAX_SAFE_INTEGER``. Each ``index`` equals its position and the
      total equals the sum of the result gas.
    * A result has exactly ``index``, ``status``, ``abort_code``, ``gas_used``,
      ``sequence_number``, ``writes`` and ``events``. ``success`` carries ``abort_code``
      null. ``abort`` and ``discard`` carry an integer in ``1..=MAX_SAFE_INTEGER``.
    * A write has a non empty ``key`` and the optional ``value`` and ``deleted`` described
      on ``StateWrite``. An event has exactly a non empty ``type`` and an object ``data``.
    * Text (including object keys) must encode as UTF-8. Write values and event data
      must be canonical JSON: null, booleans, safe integers, strings, arrays or objects.
    """

    manifest_digest: str
    parent_state_root: str
    final_state_root: str
    mode: str
    worker_name: str
    worker_version: str
    transactions: tuple[TransactionResult, ...]
    total_gas_used: int
    metrics: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        require_digest(self.manifest_digest, "receipt.manifest_digest")
        require_digest(self.parent_state_root, "receipt.parent_state_root")
        require_digest(self.final_state_root, "receipt.final_state_root")
        _require(self.mode in MODES, f"receipt.mode: expected one of {MODES}")
        _require_str(self.worker_name, "receipt.worker_name")
        _require_str(self.worker_version, "receipt.worker_version")
        _require_int(self.total_gas_used, "receipt.total_gas_used")
        object.__setattr__(self, "transactions", tuple(self.transactions))
        _require(isinstance(self.metrics, Mapping), "receipt.metrics: expected an object")
        object.__setattr__(self, "metrics", _freeze(self.metrics))
        computed_total = sum(result.gas_used for result in self.transactions)
        _require(
            computed_total == self.total_gas_used,
            f"receipt.total_gas_used: {self.total_gas_used} does not equal the sum of transaction gas {computed_total}",
        )
        for position, result in enumerate(self.transactions):
            _require(result.index == position, f"receipt.transactions: position {position} carries index {result.index}")

    def _commitment_payload(self) -> dict[str, Any]:
        """Fields a validator must reproduce. Execution mode is not committed.

        Sequential execution and Block-STM execution of the same batch must yield
        the same commitment, so the mode a worker used stays outside the digest and
        travels in the signed envelope for observability.
        """

        return {
            "version": RECEIPT_VERSION,
            "manifest_digest": self.manifest_digest,
            "parent_state_root": self.parent_state_root,
            "final_state_root": self.final_state_root,
            "worker_name": self.worker_name,
            "worker_version": self.worker_version,
            "transactions": [result.to_dict() for result in self.transactions],
            "total_gas_used": self.total_gas_used,
        }

    def to_dict(self) -> dict[str, Any]:
        """Canonical, committed representation.

        Execution metrics are deliberately excluded so that the commitment is a
        pure function of the semantic result. Latency travels in the signed
        envelope and in benchmark reports instead.
        """

        return self._commitment_payload()

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ResultReceipt":
        raw = _require_wire_object(
            raw,
            "receipt",
            (
                "version",
                "manifest_digest",
                "parent_state_root",
                "final_state_root",
                "worker_name",
                "worker_version",
                "transactions",
                "total_gas_used",
            ),
        )
        _require(
            type(raw["version"]) is int and raw["version"] == RECEIPT_VERSION,
            f"receipt.version: expected integer {RECEIPT_VERSION}",
        )
        for name in ("worker_name", "worker_version"):
            _require_canonical_leaves(raw[name], f"receipt.{name}")
        return cls(
            manifest_digest=raw["manifest_digest"],
            parent_state_root=raw["parent_state_root"],
            final_state_root=raw["final_state_root"],
            mode="sequential_only",
            worker_name=raw["worker_name"],
            worker_version=raw["worker_version"],
            transactions=tuple(
                TransactionResult.from_dict(item)
                for item in _require_array(raw["transactions"], "receipt.transactions")
            ),
            total_gas_used=raw["total_gas_used"],
        )

    @property
    def digest(self) -> str:
        return digest_hex(self._commitment_payload())

    def semantic_fields(self) -> dict[str, Any]:
        """Fields that a verifier must compare after replay."""

        return self._commitment_payload()


@dataclass(frozen=True, slots=True)
class CheckpointEntry:
    manifest_digest: str
    result_digest: str
    miner_hotkey: str
    validator_hotkey: str
    score_micro: int
    final_state_root: str

    def __post_init__(self) -> None:
        require_digest(self.manifest_digest, "checkpoint_entry.manifest_digest")
        require_digest(self.result_digest, "checkpoint_entry.result_digest")
        require_digest(self.final_state_root, "checkpoint_entry.final_state_root")
        for field_name, label in (("miner_hotkey", self.miner_hotkey), ("validator_hotkey", self.validator_hotkey)):
            name = f"checkpoint_entry.{field_name}"
            _require_str(label, name)
            _require_canonical_leaves(label, name)
        _require_int(self.score_micro, "checkpoint_entry.score_micro")

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_digest": self.manifest_digest,
            "result_digest": self.result_digest,
            "miner_hotkey": self.miner_hotkey,
            "validator_hotkey": self.validator_hotkey,
            "score_micro": self.score_micro,
            "final_state_root": self.final_state_root,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "CheckpointEntry":
        fields = (
            "manifest_digest",
            "result_digest",
            "miner_hotkey",
            "validator_hotkey",
            "score_micro",
            "final_state_root",
        )
        raw = _require_wire_object(raw, "checkpoint_entry", fields)
        return cls(**raw)


@dataclass(frozen=True, slots=True)
class CheckpointManifest:
    """Periodic public commitment published to Subtensor native commitments."""

    netuid: int
    epoch: int
    height: int
    parent_checkpoint: str
    state_root: str
    entries: tuple[CheckpointEntry, ...]
    total_transactions: int
    version: int = 1

    def __post_init__(self) -> None:
        _require_int(self.netuid, "checkpoint.netuid")
        _require_int(self.epoch, "checkpoint.epoch")
        _require_int(self.height, "checkpoint.height")
        require_digest(self.parent_checkpoint, "checkpoint.parent_checkpoint")
        require_digest(self.state_root, "checkpoint.state_root")
        _require_int(self.version, "checkpoint.version", minimum=1)
        _require_int(self.total_transactions, "checkpoint.total_transactions")
        try:
            entries = tuple(self.entries)
        except TypeError as exc:
            raise ValidationError("checkpoint.entries: expected an array") from exc
        object.__setattr__(self, "entries", entries)
        _require(all(isinstance(entry, CheckpointEntry) for entry in self.entries), "checkpoint.entries: invalid entry")

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "netuid": self.netuid,
            "epoch": self.epoch,
            "height": self.height,
            "parent_checkpoint": self.parent_checkpoint,
            "state_root": self.state_root,
            "entries": [entry.to_dict() for entry in self.entries],
            "total_transactions": self.total_transactions,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "CheckpointManifest":
        raw = _require_wire_object(
            raw,
            "checkpoint",
            (
                "version",
                "netuid",
                "epoch",
                "height",
                "parent_checkpoint",
                "state_root",
                "entries",
                "total_transactions",
            ),
        )
        return cls(
            version=raw["version"],
            netuid=raw["netuid"],
            epoch=raw["epoch"],
            height=raw["height"],
            parent_checkpoint=raw["parent_checkpoint"],
            state_root=raw["state_root"],
            entries=tuple(CheckpointEntry.from_dict(item) for item in _require_array(raw["entries"], "checkpoint.entries")),
            total_transactions=raw["total_transactions"],
        )

    @property
    def digest(self) -> str:
        return digest_hex(self.to_dict())

    def commitment_bytes(self) -> bytes:
        """Compact payload actually written on chain. The archive holds the body."""

        return canonical_json(
            {
                "kind": "ranvier/checkpoint-commitment/v1",
                "digest": self.digest,
                "height": self.height,
                "state_root": self.state_root,
                "entries": len(self.entries),
            }
        )


@dataclass(frozen=True, slots=True)
class IdempotencyKey:
    """Request identity that is stable across retries and gas re-pricing.

    The key binds the semantic batch (network, epoch, round, parent state, ordered
    transaction digests). A retry that only re-prices gas keeps the same key and
    the same manifest digest, so the coordinator returns the stored receipt. A
    retry that changes any transaction or the parent state produces a new key. A
    retry that keeps the key while changing the full manifest (for example a
    different gas limit) is a genuine conflict and is rejected.
    """

    key: str
    manifest_digest: str

    def __post_init__(self) -> None:
        require_digest(self.key, "idempotency.key")
        require_digest(self.manifest_digest, "idempotency.manifest_digest")

    @classmethod
    def from_manifest(cls, manifest: InputManifest) -> "IdempotencyKey":
        key = digest_hex(
            {
                "kind": "ranvier/request-key/v1",
                "network_domain": manifest.network_domain,
                "epoch": manifest.epoch,
                "round": manifest.round,
                "parent_state_root": manifest.parent_state_root,
                "transaction_root": manifest.transaction_root,
            }
        )
        return cls(key=key, manifest_digest=manifest.digest)

    def to_dict(self) -> dict[str, Any]:
        return {"key": self.key, "manifest_digest": self.manifest_digest}

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "IdempotencyKey":
        _require_keys(raw, ("key", "manifest_digest"), "idempotency")
        return cls(key=raw["key"], manifest_digest=raw["manifest_digest"])
