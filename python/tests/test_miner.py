"""Miner attestation and signed HTTP transport."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from helpers import base_state, chain, compile_batch, transfer
from ranvier import (
    ContentAddressedArchive,
    Ed25519Hotkey,
    InProcessWorker,
    IntegrityError,
    Miner,
    ResultReceipt,
    SignedHttpClient,
    SignedHttpServer,
    SignedReceipt,
    ValidationError,
    attestation_message,
)
from ranvier.miner import HEADER_HOTKEY, MinerError


def build_miner(archive: ContentAddressedArchive, hotkey: Ed25519Hotkey) -> tuple[Miner, object]:
    coordinator = chain(archive)
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    miner = Miner(archive, InProcessWorker(), hotkey)
    return miner, manifest


def test_execute_batch_signs_input_and_output_digests(archive, hotkey) -> None:
    miner, manifest = build_miner(archive, hotkey)
    signed = miner.execute_batch(manifest)
    assert signed.input_digest == manifest.digest
    assert signed.output_digest == signed.receipt.digest
    assert signed.hotkey == hotkey.public_key_hex()
    assert signed.scheme == "ed25519"
    assert signed.verify()
    assert signed.receipt.digest != ""
    assert archive.get_receipt(signed.receipt.digest) == signed.receipt


def test_attestation_message_binds_both_digests() -> None:
    message = attestation_message("aa" * 32, "bb" * 32)
    assert message.startswith(b"ranvier/v1/hotkey-attestation")
    assert len(message) == len(b"ranvier/v1/hotkey-attestation") + 64
    assert attestation_message("aa" * 32, "cc" * 32) != message


def test_signature_does_not_verify_for_another_input(archive, hotkey) -> None:
    miner, manifest = build_miner(archive, hotkey)
    signed = miner.execute_batch(manifest)
    assert not signed.verify(expected_input="00" * 32)


def test_signature_does_not_verify_under_another_hotkey(archive, hotkey) -> None:
    miner, manifest = build_miner(archive, hotkey)
    other = Ed25519Hotkey.from_seed_hex("22" * 32)
    signed = miner.execute_batch(manifest)
    assert not signed.verify(public_key_hex=other.public_key_hex())


def test_receipt_and_signature_cannot_be_recombined(archive, hotkey) -> None:
    miner, manifest = build_miner(archive, hotkey)
    signed = miner.execute_batch(manifest)
    forged_receipt = ResultReceipt(
        manifest_digest=signed.receipt.manifest_digest,
        parent_state_root=signed.receipt.parent_state_root,
        final_state_root="ff" * 32,
        mode=signed.receipt.mode,
        worker_name=signed.receipt.worker_name,
        worker_version=signed.receipt.worker_version,
        transactions=signed.receipt.transactions,
        total_gas_used=signed.receipt.total_gas_used,
    )
    recombined = SignedReceipt(
        input_digest=signed.input_digest,
        output_digest=forged_receipt.digest,
        hotkey=signed.hotkey,
        scheme=signed.scheme,
        signature=signed.signature,
        receipt=forged_receipt,
    )
    assert not recombined.verify()
    with pytest.raises(ValidationError):
        # A receipt whose commitment changed cannot keep the old output digest.
        SignedReceipt(
            input_digest=signed.input_digest,
            output_digest=signed.receipt.digest,
            hotkey=signed.hotkey,
            scheme=signed.scheme,
            signature=signed.signature,
            receipt=forged_receipt,
        )


def test_signed_receipt_round_trips_through_json(archive, hotkey) -> None:
    miner, manifest = build_miner(archive, hotkey)
    signed = miner.execute_batch(manifest)
    restored = SignedReceipt.from_dict(json.loads(json.dumps(signed.to_dict())))
    assert restored == signed
    assert restored.verify()


def test_signed_http_round_trip(archive, hotkey) -> None:
    miner, manifest = build_miner(archive, hotkey)
    with SignedHttpServer(miner) as server:
        client = SignedHttpClient(server.url)
        assert client.health()["hotkey"] == hotkey.public_key_hex()
        signed = client.execute_batch(manifest)
    assert signed.verify()
    assert signed.input_digest == manifest.digest


def test_signed_http_client_rejects_a_header_mismatch(archive, hotkey) -> None:
    miner, manifest = build_miner(archive, hotkey)
    signed = miner.execute_batch(manifest)
    body = json.dumps({"signed_receipt": signed.to_dict()}).encode()

    class LyingHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            return

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header(HEADER_HOTKEY, "ff" * 32)
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), LyingHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        client = SignedHttpClient(f"http://{host}:{port}")
        with pytest.raises(IntegrityError):
            client.execute_batch(manifest)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_bittensor_signer_requires_bittensor(monkeypatch) -> None:
    from ranvier.miner import BittensorHotkeySigner

    import builtins

    real_import = builtins.__import__

    def blocked(name, *args, **kwargs):
        if name == "bittensor":
            raise ImportError("blocked for the test")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", blocked)
    with pytest.raises(MinerError):
        BittensorHotkeySigner()
