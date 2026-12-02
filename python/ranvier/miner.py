"""Miner role: execute batches in the worker and attest with a Bittensor hotkey.

A miner receipt is only useful to the network when a validator can bind it to the
inputs and to the miner identity. The attestation therefore covers both digests:

    message = "ranvier/v1/hotkey-attestation" || input_digest || output_digest

The input digest is the manifest digest and the output digest is the receipt
commitment digest. A miner that returns a valid signature over a different receipt
cannot claim the batch, and a validator that receives one receipt and a signature
for another detects the mismatch before any replay work is spent.

Transport is signed HTTP compatible with the Bittensor v11 wallet model: the
hotkey public key, the two digests, and the signature travel in headers, and the
receipt body travels independently. In production the signer is the sr25519
hotkey of the miner wallet. The Ed25519 signer below is the local development and
test backend, and both implement the same :class:`HotkeySigner` interface so the
orchestration code does not change.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Mapping, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .archive import ContentAddressedArchive
from .models import (
    InputManifest,
    IntegrityError,
    RanvierError,
    ResultReceipt,
    ValidationError,
    canonical_json,
)
from .state import snapshot_state
from .worker import WorkerClient

__all__ = [
    "ATTESTATION_DOMAIN",
    "HotkeySigner",
    "Ed25519Hotkey",
    "BittensorHotkeySigner",
    "SignedReceipt",
    "Miner",
    "SignedHttpClient",
    "SignedHttpServer",
    "attestation_message",
]

ATTESTATION_DOMAIN = b"ranvier/v1/hotkey-attestation"
HEADER_HOTKEY = "X-Ranvier-Hotkey"
HEADER_SCHEME = "X-Ranvier-Scheme"
HEADER_INPUT = "X-Ranvier-Input-Digest"
HEADER_OUTPUT = "X-Ranvier-Output-Digest"
HEADER_SIGNATURE = "X-Ranvier-Signature"


class MinerError(RanvierError):
    """Raised when the miner cannot produce an attestable receipt."""


def attestation_message(input_digest: str, output_digest: str) -> bytes:
    return ATTESTATION_DOMAIN + bytes.fromhex(input_digest) + bytes.fromhex(output_digest)


class HotkeySigner(Protocol):
    scheme: str

    def public_key_hex(self) -> str:
        ...

    def sign(self, message: bytes) -> str:
        ...


class Ed25519Hotkey:
    """Local development signer. Deterministic key material is allowed for tests."""

    scheme = "ed25519"

    def __init__(self, private_key: Ed25519PrivateKey | None = None, seed: bytes | None = None) -> None:
        if private_key is not None:
            self._key = private_key
        elif seed is not None:
            self._key = Ed25519PrivateKey.from_private_bytes(seed)
        else:
            self._key = Ed25519PrivateKey.generate()

    @classmethod
    def from_seed_hex(cls, seed_hex: str) -> "Ed25519Hotkey":
        return cls(seed=bytes.fromhex(seed_hex))

    def public_key_hex(self) -> str:
        return self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    def sign(self, message: bytes) -> str:
        return self._key.sign(message).hex()

    @staticmethod
    def verify(public_key_hex: str, message: bytes, signature_hex: str) -> bool:
        try:
            key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
            key.verify(bytes.fromhex(signature_hex), message)
            return True
        except (InvalidSignature, ValueError):
            return False

    @property
    def ss58_address(self) -> str:
        return self.public_key_hex()


class BittensorHotkeySigner:
    """Adapter for a real Bittensor v11 wallet hotkey (sr25519).

    ``bittensor`` is imported lazily so the package stays usable on worker hosts
    that only run the coordination tests. The returned signature is the raw
    signature produced by the wallet, and the scheme reported to validators is the
    signature version reported by the wallet (0 for ed25519, 1 for sr25519).
    """

    scheme = "sr25519"

    def __init__(self, wallet: Any | None = None, wallet_path: str | None = None, hotkey_name: str = "default") -> None:
        if wallet is None:
            try:
                import bittensor as bt  # type: ignore[import-not-found]
            except ImportError as exc:  # pragma: no cover - depends on host
                raise MinerError("bittensor is not installed on this host") from exc
            wallet = bt.wallet(name=wallet_path or "default", hotkey=hotkey_name)
        self._wallet = wallet

    def public_key_hex(self) -> str:
        public_key = self._wallet.hotkey.public_key
        return bytes(public_key).hex() if not isinstance(public_key, str) else public_key

    @property
    def ss58_address(self) -> str:
        return self._wallet.hotkey.ss58_address

    def sign(self, message: bytes) -> str:
        signature = self._wallet.hotkey.sign(message)
        if isinstance(signature, tuple):  # bittensor returns (signature, version)
            signature = signature[0]
        return bytes(signature).hex()


@dataclass(frozen=True, slots=True)
class SignedReceipt:
    input_digest: str
    output_digest: str
    hotkey: str
    scheme: str
    signature: str
    receipt: ResultReceipt
    latency_ms: int = 0
    worker: str = ""
    execution_mode: str = ""

    def __post_init__(self) -> None:
        if self.input_digest != self.receipt.manifest_digest:
            raise ValidationError("signed_receipt: input digest does not match the receipt manifest digest")
        if self.output_digest != self.receipt.digest:
            raise ValidationError("signed_receipt: output digest does not match the receipt commitment")
        if len(bytes.fromhex(self.signature)) == 0:
            raise ValidationError("signed_receipt: signature is empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 1,
            "input_digest": self.input_digest,
            "output_digest": self.output_digest,
            "hotkey": self.hotkey,
            "scheme": self.scheme,
            "signature": self.signature,
            "latency_ms": self.latency_ms,
            "worker": self.worker,
            "execution_mode": self.execution_mode,
            "receipt": self.receipt.to_dict(),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "SignedReceipt":
        return cls(
            input_digest=raw["input_digest"],
            output_digest=raw["output_digest"],
            hotkey=raw["hotkey"],
            scheme=raw["scheme"],
            signature=raw["signature"],
            latency_ms=int(raw.get("latency_ms", 0)),
            worker=raw.get("worker", ""),
            execution_mode=raw.get("execution_mode", ""),
            receipt=ResultReceipt.from_dict(raw["receipt"]),
        )

    @property
    def message(self) -> bytes:
        return attestation_message(self.input_digest, self.output_digest)

    def digest(self) -> str:
        return hashlib.sha256(canonical_json(self.to_dict())).hexdigest()

    def verify(self, public_key_hex: str | None = None, expected_input: str | None = None) -> bool:
        hotkey = public_key_hex or self.hotkey
        if expected_input is not None and self.input_digest != expected_input:
            return False
        if self.scheme == "ed25519":
            return Ed25519Hotkey.verify(hotkey, self.message, self.signature)
        if self.scheme == "sr25519":  # pragma: no cover - requires bittensor
            try:
                import bittensor as bt  # type: ignore[import-not-found]

                return bool(bt.Keypair(ss58_address=hotkey).verify(self.message, bytes.fromhex(self.signature)))
            except Exception:
                return False
        return False


class Miner:
    def __init__(
        self,
        archive: ContentAddressedArchive,
        worker: WorkerClient,
        hotkey: HotkeySigner,
        *,
        mode: str = "sequential_only",
        worker_version: str = "0.1.0",
    ) -> None:
        self.archive = archive
        self.worker = worker
        self.hotkey = hotkey
        self.mode = mode
        self.worker_version = worker_version

    @property
    def hotkey_address(self) -> str:
        return self.hotkey.public_key_hex()

    def execute_batch(self, manifest: InputManifest, state: Mapping[str, Any] | None = None) -> SignedReceipt:
        authoritative = state if state is not None else self.archive.get_state(manifest.parent_state_root)
        started = time.perf_counter()
        receipt = self.worker.execute(manifest, snapshot_state(authoritative), mode=self.mode)
        latency_ms = max(0, int(round((time.perf_counter() - started) * 1000)))
        if receipt.manifest_digest != manifest.digest:
            raise MinerError("miner: worker receipt is bound to a different manifest")
        signature = self.hotkey.sign(attestation_message(manifest.digest, receipt.digest))
        signed = SignedReceipt(
            input_digest=manifest.digest,
            output_digest=receipt.digest,
            hotkey=self.hotkey_address,
            scheme=self.hotkey.scheme,
            signature=signature,
            receipt=receipt,
            latency_ms=latency_ms,
            worker=f"{receipt.worker_name}/{receipt.worker_version}",
            execution_mode=receipt.mode,
        )
        self.archive.put_receipt(receipt)
        return signed


# -- signed HTTP transport -------------------------------------------------


class SignedHttpServer:
    """Minimal HTTP endpoint that serves signed receipts for posted batches."""

    def __init__(self, miner: Miner, host: str = "127.0.0.1", port: int = 0) -> None:
        self.miner = miner
        self._server = ThreadingHTTPServer((host, port), self._handler_class())
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        host, port = self._server.server_address[:2]
        return str(host), int(port)

    @property
    def url(self) -> str:
        host, port = self.address
        return f"http://{host}:{port}"

    def _handler_class(self) -> type[BaseHTTPRequestHandler]:
        miner = self.miner

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
                return

            def do_GET(self) -> None:  # noqa: N802 - stdlib naming
                if self.path == "/health":
                    self._respond(200, {"status": "ok", "hotkey": miner.hotkey_address})
                    return
                self._respond(404, {"error": "unknown path"})

            def do_POST(self) -> None:  # noqa: N802 - stdlib naming
                if self.path != "/v1/execute":
                    self._respond(404, {"error": "unknown path"})
                    return
                length = int(self.headers.get("Content-Length", "0"))
                try:
                    body = json.loads(self.rfile.read(length))
                    manifest = InputManifest.from_dict(body["manifest"])
                    state = body.get("state")
                    if state is None:
                        state = miner.archive.get_state(manifest.parent_state_root)
                    signed = miner.execute_batch(manifest, state)
                except Exception as exc:  # pragma: no cover - error path
                    self._respond(400, {"error": type(exc).__name__, "message": str(exc)})
                    return
                payload = signed.to_dict()
                self._respond(
                    200,
                    {"signed_receipt": payload},
                    extra_headers={
                        HEADER_HOTKEY: signed.hotkey,
                        HEADER_SCHEME: signed.scheme,
                        HEADER_INPUT: signed.input_digest,
                        HEADER_OUTPUT: signed.output_digest,
                        HEADER_SIGNATURE: signed.signature,
                    },
                )

            def _respond(self, status: int, payload: Mapping[str, Any], extra_headers: Mapping[str, str] | None = None) -> None:
                body = canonical_json(payload)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for key, value in (extra_headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(body)

        return Handler

    def start(self) -> "SignedHttpServer":
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> "SignedHttpServer":
        return self.start()

    def __exit__(self, *exc_info: Any) -> None:
        self.stop()


class SignedHttpClient:
    """Client used by validators to collect signed receipts from a miner endpoint."""

    def __init__(self, base_url: str, timeout_s: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_s = timeout_s

    def health(self) -> dict[str, Any]:
        with urllib.request.urlopen(f"{self.base_url}/health", timeout=self.timeout_s) as response:
            return json.loads(response.read())

    def execute_batch(
        self,
        manifest: InputManifest,
        state: Mapping[str, Any] | None = None,
    ) -> SignedReceipt:
        body = canonical_json({"manifest": manifest.to_dict(), "state": snapshot_state(state) if state else None})
        request = urllib.request.Request(
            f"{self.base_url}/v1/execute",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_s) as response:
                headers = response.headers
                payload = json.loads(response.read())
        except urllib.error.HTTPError as exc:
            raise MinerError(f"transport: miner returned HTTP {exc.code}: {exc.read()[:400]!r}") from exc
        except urllib.error.URLError as exc:
            raise MinerError(f"transport: cannot reach miner at {self.base_url}: {exc}") from exc

        signed = SignedReceipt.from_dict(payload["signed_receipt"])
        for header, expected in (
            (HEADER_HOTKEY, signed.hotkey),
            (HEADER_INPUT, signed.input_digest),
            (HEADER_OUTPUT, signed.output_digest),
            (HEADER_SIGNATURE, signed.signature),
        ):
            if headers.get(header) != expected:
                raise IntegrityError(f"transport: header {header} does not match the signed body")
        if not signed.verify():
            raise IntegrityError("transport: receipt signature does not verify against the advertised hotkey")
        return signed
