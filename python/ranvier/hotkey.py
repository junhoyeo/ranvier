"""Hotkey signing and verification shared by request and receipt envelopes."""

from __future__ import annotations

import re
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .models import RanvierError, ValidationError


class MinerError(RanvierError):
    """Raised when the miner cannot produce an attestable receipt."""


def _check_identity(hotkey: str, scheme: str) -> None:
    if scheme not in ("ed25519", "sr25519"):
        raise ValidationError("hotkey: expected ed25519 or sr25519 scheme")
    if not isinstance(hotkey, str) or not re.fullmatch(r"[0-9a-f]{64}", hotkey):
        raise ValidationError("hotkey: expected a lowercase hex public key (32 bytes)")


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
    that only run the coordination tests. The envelope carries the raw public
    key and signature. It does not encode the public key as an SS58 address.
    """

    scheme = "sr25519"

    def __init__(self, wallet: Any | None = None, wallet_name: str = "default", hotkey_name: str = "default") -> None:
        if wallet is None:
            try:
                import bittensor as bt  # type: ignore[import-not-found]
            except ImportError as exc:  # pragma: no cover - depends on host
                raise MinerError("bittensor is not installed on this host") from exc
            wallet = bt.Wallet(name=wallet_name, hotkey=hotkey_name)
        if wallet.hotkey.crypto_type != 1:
            raise MinerError("miner: configured wallet hotkey must use sr25519")
        self._wallet = wallet

    def public_key_hex(self) -> str:
        public_key = self._wallet.hotkey.public_key
        return bytes(public_key).hex() if not isinstance(public_key, str) else public_key

    @property
    def ss58_address(self) -> str:
        return self._wallet.hotkey.ss58_address

    def sign(self, message: bytes) -> str:
        return bytes(self._wallet.hotkey.sign(message)).hex()


def verify_hotkey_signature(hotkey: str, scheme: str, message: bytes, signature: str) -> bool:
    if scheme == "ed25519":
        return Ed25519Hotkey.verify(hotkey, message, signature)
    if scheme == "sr25519":
        try:
            from bittensor import sp_core  # type: ignore[import-not-found]
        except ImportError as exc:
            raise MinerError("sr25519 verification requires the bittensor optional dependencies") from exc
        try:
            address = sp_core.ss58_encode(bytes.fromhex(hotkey))
            return sp_core.verify_strict(
                message, bytes.fromhex(signature), address, sp_core.CRYPTO_SR25519
            )
        except ValueError:
            return False
    return False
