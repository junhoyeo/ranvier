# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Provisional RPC header mapping; not a finality or receipt proof.

The caller must separately authenticate the Substrate header and receipt under
#247. Matching the RPC header hash and Frontier digest alone proves no finality.
"""
import hashlib
import types

import native_settlement as native


def _compact(blob, offset):
    if offset >= len(blob): raise ValueError("truncated compact integer")
    first = blob[offset]
    mode = first & 3
    size = (1, 2, 4)[mode] if mode < 3 else (first >> 2) + 5
    end = offset + size
    if end > len(blob): raise ValueError("truncated compact integer")
    if mode == 3:
        value = int.from_bytes(blob[offset+1:end], "little")
        if blob[end-1] == 0 or value < (1 << 30): raise ValueError("noncanonical compact integer")
    else:
        value = int.from_bytes(blob[offset:end], "little") >> 2
        if (mode == 1 and value < 64) or (mode == 2 and value < 16384):
            raise ValueError("noncanonical compact integer")
    return value, end


def _digest_item(raw):
    if not raw: raise ValueError("empty digest item")
    tag = raw[0]
    if tag == 8:
        raise ValueError("runtime update digest not supported by receipt verifier")
    if tag not in (0, 4, 5, 6): raise ValueError("unknown digest item")
    offset = 1
    engine = None
    if tag != 0:
        if len(raw) < 5: raise ValueError("truncated engine id")
        engine, offset = raw[1:5], 5
    size, offset = _compact(raw, offset)
    if offset + size != len(raw): raise ValueError("truncated or trailing digest bytes")
    return tag, engine, raw[offset:]


def _frontier_hashes(logs):
    result = None
    for encoded in logs:
        if not isinstance(encoded, str) or not encoded.startswith("0x"): raise ValueError("invalid digest hex")
        tag, engine, payload = _digest_item(bytes.fromhex(encoded[2:]))
        if tag == 6 and engine == b"fron": raise ValueError("Frontier pre-log not supported")
        if tag != 4 or engine != b"fron": continue
        if result is not None: raise ValueError("multiple Frontier consensus logs")
        if len(payload) < 34 or payload[0] != 1: raise ValueError("invalid Frontier post-log")
        count, offset = _compact(payload, 33)
        if len(payload) - offset != count * 32: raise ValueError("invalid transaction hashes vector")
        result = (payload[1:33], [payload[i:i+32] for i in range(offset, len(payload), 32)])
    if result is None: raise ValueError("missing Frontier post-log")
    return result


def _pinned_encoder():
    path = native.RUNNER_DIR / "capture_grandpa.py"
    source = path.read_bytes()
    if hashlib.sha256(source).hexdigest() != native.RUNNER_SHA256["capture_grandpa"]:
        raise ValueError("pinned header encoder mismatch")
    module = types.ModuleType("frontier_mapping_pinned_capture")
    module.__file__ = str(path)
    exec(compile(source, str(path), "exec"), module.__dict__)
    return module.scale_header


def map_header(header, substrate_hash, ethereum_hash):
    """Compare an RPC header and receipt hash, without authenticating either."""
    for field in ("parentHash", "stateRoot", "extrinsicsRoot"):
        value = header[field]
        if not isinstance(value, str) or not value.startswith("0x") or len(bytes.fromhex(value[2:])) != 32:
            raise ValueError("invalid header field")
    number = int(header["number"], 16)
    if number < 0 or number >= 2**32: raise ValueError("invalid block number")
    logs = header["digest"]["logs"]
    if not isinstance(logs, list): raise ValueError("invalid digest list")
    evm_hash, tx_hashes = _frontier_hashes(logs)
    scale = _pinned_encoder()(header)
    if not isinstance(substrate_hash, str) or "0x" + hashlib.blake2b(scale, digest_size=32).hexdigest() != substrate_hash.lower():
        raise ValueError("Substrate header hash mismatch")
    if not isinstance(ethereum_hash, str) or "0x" + evm_hash.hex() != ethereum_hash.lower():
        raise ValueError("Frontier Ethereum block hash mismatch")
    return {"scope":"provisional RPC header mapping; not a finality or receipt proof",
        "substrate_hash":substrate_hash.lower(), "substrate_parent":header["parentHash"].lower(),
        "ethereum_hash":"0x"+evm_hash.hex(),
        "number":number, "transaction_hashes":["0x"+v.hex() for v in tx_hashes]}
