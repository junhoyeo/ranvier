"""Miner attestation and signed HTTP transport."""

from __future__ import annotations

import json
import urllib.request
from email.message import Message
from io import BytesIO

import pytest

from helpers import chain, compile_batch, transfer
from ranvier import (
    BittensorHotkeySigner,
    ContentAddressedArchive,
    Coordinator,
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
import ranvier.miner as miner_module
from ranvier.miner import HEADER_HOTKEY, HEADER_SCHEME, HotkeySigner, _read_response
from ranvier.models import canonical_json


def build_miner(archive: ContentAddressedArchive, hotkey: HotkeySigner) -> tuple[Miner, object]:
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


@pytest.mark.parametrize("field,value", [("version", True), ("scheme", "unknown"), ("latency_ms", "10"), ("signature", "missing")])
def test_decoder_rejects_invalid_envelope_fields(archive, hotkey, field, value) -> None:
    miner, manifest = build_miner(archive, hotkey)
    raw = miner.execute_batch(manifest).to_dict()
    raw[field] = value
    with pytest.raises(ValidationError, match=field):
        SignedReceipt.from_dict(raw)


def test_decoder_reports_missing_nested_field(archive, hotkey) -> None:
    miner, manifest = build_miner(archive, hotkey)
    raw = miner.execute_batch(manifest).to_dict()
    del raw["receipt"]["total_gas_used"]
    with pytest.raises(ValidationError, match="total_gas_used"):
        SignedReceipt.from_dict(raw)


def test_decoder_verifies_signature(archive, hotkey) -> None:
    miner, manifest = build_miner(archive, hotkey)
    raw = miner.execute_batch(manifest).to_dict()
    raw["signature"] = hotkey.sign(b"different message")
    with pytest.raises(ValidationError, match="attestation"):
        SignedReceipt.from_dict(raw)


def test_http_body_limit_is_inclusive() -> None:
    # Exercise the configured boundary on a small ordinary JSON document.
    body = b'{"status":"ok"}'
    assert _read_response(BytesIO(body), len(body)) == {"status": "ok"}
    with pytest.raises(ValidationError, match="body limit"):
        _read_response(BytesIO(body + b" "), len(body))


def test_sdk_sr25519_receipt_over_http(archive, tmp_path) -> None:
    bt = pytest.importorskip("bittensor")
    sdk = pytest.importorskip("bittensor.sp_core")
    wallet = bt.Wallet(path=str(tmp_path), name="receipt-test", hotkey="miner")
    wallet.create_new_hotkey(suppress=True)
    key = wallet.hotkey
    signer = BittensorHotkeySigner(wallet=wallet)
    miner, manifest = build_miner(archive, signer)
    caller_wallet = bt.Wallet(path=str(tmp_path), name="receipt-test", hotkey="validator")
    caller_wallet.create_new_hotkey(suppress=True)
    caller = BittensorHotkeySigner(wallet=caller_wallet)
    with SignedHttpServer(miner, authorized_callers={caller.public_key_hex(): caller.scheme}) as server:
        client = SignedHttpClient(server.url, caller=caller, expected_hotkey=key.public_key.hex(), expected_scheme="sr25519")
        signed = client.execute_batch(manifest)
    assert signed.hotkey == key.public_key.hex()
    assert sdk.verify_strict(signed.message, bytes.fromhex(signed.signature), key.ss58_address, key.crypto_type)


def test_client_keeps_explicit_empty_state(archive, hotkey, tmp_path) -> None:
    coordinator = Coordinator(archive, InProcessWorker())
    coordinator.initialize({})
    manifest = compile_batch(coordinator, [transfer("alice", "bob", 10)])
    miner = Miner(ContentAddressedArchive(tmp_path / "miner"), InProcessWorker(), hotkey)
    # The miner cannot look up this parent locally; the explicit snapshot is required.
    caller = Ed25519Hotkey()
    with SignedHttpServer(miner, authorized_callers={caller.public_key_hex(): caller.scheme}) as server:
        client = SignedHttpClient(server.url, caller=caller, expected_hotkey=hotkey.public_key_hex(), expected_scheme=hotkey.scheme)
        signed = client.execute_batch(manifest, {})
    assert signed.receipt.parent_state_root == manifest.parent_state_root


def test_client_requires_requested_identity_and_input(archive, hotkey) -> None:
    miner, manifest = build_miner(archive, hotkey)
    signed = miner.execute_batch(manifest)
    payload = {"signed_receipt": signed.to_dict()}
    other = Ed25519Hotkey()
    headers = Message()
    client = SignedHttpClient("http://localhost", caller=Ed25519Hotkey(), expected_hotkey=other.public_key_hex(), expected_scheme=other.scheme)
    with pytest.raises(IntegrityError, match="requested miner identity"):
        client._decode_receipt(manifest, headers, payload)
    client = SignedHttpClient("http://localhost", caller=Ed25519Hotkey(), expected_hotkey=hotkey.public_key_hex(), expected_scheme=hotkey.scheme)
    other_manifest = compile_batch(chain(archive), [transfer("alice", "bob", 1)])
    with pytest.raises(IntegrityError, match="requested manifest"):
        client._decode_receipt(other_manifest, headers, payload)
    headers[HEADER_HOTKEY] = signed.hotkey
    headers[HEADER_SCHEME] = "sr25519"
    with pytest.raises(IntegrityError, match=HEADER_SCHEME):
        client._decode_receipt(manifest, headers, payload)


def test_signed_http_round_trip(archive, hotkey) -> None:
    miner, manifest = build_miner(archive, hotkey)
    caller = Ed25519Hotkey()
    with SignedHttpServer(miner, authorized_callers={caller.public_key_hex(): caller.scheme}) as server:
        client = SignedHttpClient(server.url, caller=caller, expected_hotkey=hotkey.public_key_hex(), expected_scheme=hotkey.scheme)
        assert client.health()["hotkey"] == hotkey.public_key_hex()
        signed = client.execute_batch(manifest)
    assert signed.verify()
    assert signed.input_digest == manifest.digest


def test_oversized_request_is_refused_before_signing_or_transport(archive, hotkey, monkeypatch) -> None:
    _, manifest = build_miner(archive, hotkey)
    body = canonical_json({"manifest": manifest.to_dict(), "state": None})
    monkeypatch.setattr(miner_module, "MAX_HTTP_BODY_BYTES", len(body) - 1)

    def forbidden(*args, **kwargs):
        pytest.fail("an oversized request must not reach the signer or transport")

    monkeypatch.setattr(miner_module, "signed_request_headers", forbidden)
    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    client = SignedHttpClient("http://127.0.0.1", caller=hotkey, expected_hotkey=hotkey.public_key_hex(),
                              expected_scheme=hotkey.scheme)
    with pytest.raises(ValidationError, match="request exceeds"):
        client.execute_batch(manifest)


def test_exact_fit_request_reaches_the_loopback_miner(archive, hotkey, monkeypatch) -> None:
    miner, manifest = build_miner(archive, hotkey)
    body = canonical_json({"manifest": manifest.to_dict(), "state": None})
    # Constrain the request checks in both peers; response reads have their own test above.
    monkeypatch.setattr(miner_module, "MAX_HTTP_BODY_BYTES", len(body))
    caller = Ed25519Hotkey.from_seed_hex("22" * 32)
    with SignedHttpServer(miner, authorized_callers={caller.public_key_hex(): caller.scheme}) as server:
        client = SignedHttpClient(server.url, caller=caller, expected_hotkey=hotkey.public_key_hex(),
                                  expected_scheme=hotkey.scheme)
        signed = client.execute_batch(manifest)
    assert signed.verify() and signed.input_digest == manifest.digest


def test_valid_json_spacing_is_authenticated_as_received(archive, hotkey) -> None:
    miner, manifest = build_miner(archive, hotkey)
    caller = Ed25519Hotkey.from_seed_hex("22" * 32)
    body = json.dumps({"state": None, "manifest": manifest.to_dict()}, indent=2).encode("utf-8")
    headers = {"Content-Type": "application/json",
               **miner_module.signed_request_headers(body, caller, hotkey.public_key_hex(), hotkey.scheme)}
    with SignedHttpServer(miner, authorized_callers={caller.public_key_hex(): caller.scheme}) as server:
        request = urllib.request.Request(server.url + miner_module.EXECUTE_PATH, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(request, timeout=miner_module.HTTP_READ_TIMEOUT_S) as reply:
            signed = SignedReceipt.from_dict(_read_response(reply)["signed_receipt"])
    assert signed.verify() and signed.input_digest == manifest.digest


@pytest.mark.parametrize("body", [
    b'{"label":"ok","label":"ok"}', '{"status":"ok"}'.encode("utf-16"),
    b'{"count":1.0}', b'[]',
])
def test_http_response_requires_a_reference_json_object(body) -> None:
    with pytest.raises(ValidationError, match="transport"):
        _read_response(BytesIO(body))
