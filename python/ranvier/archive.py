"""Content addressed storage for manifests, state snapshots, and receipts.

Every artifact is addressed by the SHA-256 digest of its canonical encoding. The
store is append only: writing the same bytes twice is idempotent because the
digest, and therefore the path, is identical. Reads re-hash the payload so that
bit rot or tampering is detected before an artifact reaches an executor.

Layout:

    <root>/blobs/<aa>/<bb>/<digest>    canonical JSON body
    <root>/index/<kind>/<digest>       empty marker used for typed discovery
    <root>/head.json                   canonical head maintained by the coordinator
"""

from __future__ import annotations

import os
import tempfile
import threading
from pathlib import Path
from typing import Any, Iterator, Mapping

from .models import (
    CanonicalizationError,
    CheckpointManifest,
    InputManifest,
    IntegrityError,
    ResultReceipt,
    ValidationError,
    canonical_json,
    parse_reference_json,
    sha256_hex,
    require_digest,
)
from .state import snapshot_state, state_root, state_to_json

__all__ = ["ContentAddressedArchive", "KINDS"]

KINDS = ("manifest", "state", "receipt", "checkpoint", "idempotency", "seed")


class ContentAddressedArchive:
    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = Path(root)
        (self.root / "blobs").mkdir(parents=True, exist_ok=True)
        (self.root / "index").mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    # -- raw access ---------------------------------------------------------

    def path_for(self, digest: str) -> Path:
        require_digest(digest, "digest")
        return self.root / "blobs" / digest[:2] / digest[2:4] / digest

    def put_bytes(self, data: bytes) -> str:
        digest = sha256_hex(data)
        target = self.path_for(digest)
        if target.exists():
            self._check(path=target, expected=digest)
            return digest
        target.parent.mkdir(parents=True, exist_ok=True)
        handle, temporary = tempfile.mkstemp(dir=str(target.parent), prefix=".tmp-")
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        except BaseException:
            if os.path.exists(temporary):
                os.unlink(temporary)
            raise
        return digest

    def get_bytes(self, digest: str) -> bytes:
        target = self.path_for(digest)
        if not target.exists():
            raise KeyError(f"archive: no artifact with digest {digest}")
        data = target.read_bytes()
        actual = sha256_hex(data)
        if actual != digest:
            raise IntegrityError(f"archive: digest mismatch for {digest}, payload hashes to {actual}")
        return data

    def has(self, digest: str) -> bool:
        return self.path_for(digest).exists()

    # -- typed access -------------------------------------------------------

    @staticmethod
    def _check_kind(kind: str) -> None:
        if kind not in KINDS:
            raise ValidationError(f"kind: unknown artifact kind {kind}")

    def _mark(self, kind: str, digest: str) -> None:
        marker = self.root / "index" / kind / digest
        if marker.exists():
            return
        marker.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            handle, temporary = tempfile.mkstemp(dir=str(marker.parent), prefix=".tmp-")
            os.close(handle)
            os.replace(temporary, marker)

    def put_object(self, kind: str, value: Any) -> str:
        self._check_kind(kind)
        body = canonical_json(value)
        digest = self.put_bytes(body)
        self._mark(kind, digest)
        return digest

    def get_object(self, kind: str, digest: str) -> Any:
        self._check_kind(kind)
        data = self.get_bytes(digest)
        try:
            return parse_reference_json(data)
        except CanonicalizationError as exc:
            raise IntegrityError(f"archive: {kind} {digest} is not valid reference JSON: {exc}") from exc

    def list_digests(self, kind: str) -> list[str]:
        self._check_kind(kind)
        directory = self.root / "index" / kind
        if not directory.exists():
            return []
        return sorted(entry.name for entry in directory.iterdir() if entry.is_file())

    def put_manifest(self, manifest: InputManifest) -> str:
        digest = self.put_object("manifest", manifest.to_dict())
        if digest != manifest.digest:
            raise IntegrityError("archive: manifest digest changed during encoding")
        return digest

    def get_manifest(self, digest: str) -> InputManifest:
        manifest = InputManifest.from_dict(self.get_object("manifest", digest))
        if manifest.digest != digest:
            raise IntegrityError(f"archive: manifest {digest} does not re-encode to the same digest")
        return manifest

    def put_state(self, state: Mapping[str, Any]) -> str:
        normalized = snapshot_state(state)
        body = state_to_json(normalized)
        digest = self.put_bytes(body)
        if digest != state_root(normalized):
            raise IntegrityError("archive: state digest does not match the computed state root")
        self._mark("state", digest)
        return digest

    def get_state(self, digest: str) -> dict[str, Any]:
        normalized = snapshot_state(self.get_object("state", digest))
        if state_root(normalized) != digest:
            raise IntegrityError(f"archive: state {digest} does not re-encode to the same root")
        return normalized

    def put_receipt(self, receipt: ResultReceipt) -> str:
        digest = self.put_object("receipt", receipt.to_dict())
        if digest != receipt.digest:
            raise IntegrityError("archive: receipt digest changed during encoding")
        return digest

    def get_receipt(self, digest: str) -> ResultReceipt:
        receipt = ResultReceipt.from_dict(self.get_object("receipt", digest))
        if receipt.digest != digest:
            raise IntegrityError(f"archive: receipt {digest} does not re-encode to the same digest")
        return receipt

    def put_checkpoint(self, checkpoint: CheckpointManifest) -> str:
        digest = self.put_object("checkpoint", checkpoint.to_dict())
        if digest != checkpoint.digest:
            raise IntegrityError("archive: checkpoint digest changed during encoding")
        return digest

    def get_checkpoint(self, digest: str) -> CheckpointManifest:
        checkpoint = CheckpointManifest.from_dict(self.get_object("checkpoint", digest))
        if checkpoint.digest != digest:
            raise IntegrityError(f"archive: checkpoint {digest} does not re-encode to the same digest")
        return checkpoint

    # -- maintenance --------------------------------------------------------

    def iter_blobs(self) -> Iterator[tuple[str, Path]]:
        base = self.root / "blobs"
        for prefix in sorted(base.iterdir()) if base.exists() else []:
            if not prefix.is_dir():
                continue
            for bucket in sorted(prefix.iterdir()):
                if not bucket.is_dir():
                    continue
                for blob in sorted(bucket.iterdir()):
                    yield blob.name, blob

    def verify(self) -> int:
        """Re-hash every stored blob and return the number of verified artifacts."""

        verified = 0
        for digest, blob in self.iter_blobs():
            self._check(path=blob, expected=digest)
            verified += 1
        return verified

    @staticmethod
    def _check(path: Path, expected: str) -> None:
        actual = sha256_hex(path.read_bytes())
        if actual != expected:
            raise IntegrityError(f"archive: {path} hashes to {actual} instead of {expected}")

    def stats(self) -> dict[str, int]:
        blobs = 0
        size = 0
        for _, blob in self.iter_blobs():
            blobs += 1
            size += blob.stat().st_size
        return {
            "blobs": blobs,
            "bytes": size,
            "manifests": len(self.list_digests("manifest")),
            "receipts": len(self.list_digests("receipt")),
            "states": len(self.list_digests("state")),
            "checkpoints": len(self.list_digests("checkpoint")),
        }
