#!/usr/bin/env -S uv run --offline --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Authenticated storage witnesses for the private synthetic Autopilot market.

Capture is read-only: four compact multi-key RPC proofs cover the registry and
market immediately before/after their independently authenticated Frontier
receipts.  Verification is offline once a caller supplies those authenticated
receipt roots.  The synthetic market has no custody, deposits, or withdrawals.
"""

import hashlib
import json
from pathlib import Path
import sys
import tempfile

from eth_utils import keccak

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "recursive-integration"))
from verify_finalized_payout import evm_storage_key, raw, read_proof, require  # noqa: E402
from verify import KEYS, statement  # noqa: E402


MASK64 = (1 << 64) - 1
INITIAL_USDC = 20_000_000_000
TOTAL_BTC = 36_000_000


def _hex(value: bytes) -> str:
    return "0x" + value.hex()


def _u64(value: bytes, offset: int) -> int:
    return (int.from_bytes(value, "big") >> (8 * offset)) & MASK64


def _map_slot(identifier: bytes, slot: int) -> int:
    require(len(identifier) == 32 and 0 <= slot < 2**256, "bad mapping identity")
    return int.from_bytes(keccak(identifier + slot.to_bytes(32, "big")), "big")


def _statement(archive):
    kind = archive.get("kind")
    require(kind in ("policy", "execution"), "archive kind is required")
    public, _proof, _transaction = statement(archive, kind, KEYS[kind])
    identifier = public[:32] if kind == "policy" else public[78:110]
    return kind, identifier, hashlib.sha256(public).digest()


def _archive_event(archive):
    event = archive.get("event", archive)
    require(event.get("ok") is True and event.get("type") == "swap", "not a successful swap")
    before, after = event["before"], event["after"]
    return event, before, after


def _block(node, height: int):
    block_hash = node.rpc("chain_getBlockHash", height)
    header = node.rpc("chain_getHeader", block_hash)
    root = header.get("stateRoot")
    require(isinstance(root, str) and len(raw(root)) == 32, "bad state root")
    return {"blockHash": block_hash, "stateRoot": root}


def _proof(node, keys, block_hash):
    row = node.raw_rpc("state_getReadProof", keys, block_hash)
    require(row.get("result", {}).get("at") == block_hash, "state proof block mismatch")
    return row


def _state(node, address: str, identifier: bytes, role: str, height: int):
    block = _block(node, height)
    keys = _expected_keys(address, identifier, role)
    return {
        **block,
        "keys": keys,
        "proof": _proof(node, list(keys.values()), block["blockHash"]),
    }


def capture_state(node, registration, settlement, archive) -> dict:
    """Return JSON-safe proofs for all market transition state, without paths.

    ``node`` is an already identity-checked private-chain RPC facade.  The
    caller owns all networking; this function sends only four read-proof RPCs.
    """
    kind, identifier, digest = _statement(archive)
    event, _before, _after = _archive_event(archive)
    require(registration["kind"] == settlement["kind"] == kind, "receipt kinds differ")
    require(
        registration["transaction"] == settlement["transaction"] == event["txHash"],
        "Move transaction differs",
    )
    require(
        registration["statementSha256"] == settlement["statementSha256"] == digest.hex(),
        "statement digest differs",
    )
    require(
        registration["registry"].lower() == settlement["registry"].lower(),
        "registry differs",
    )
    registry = registration["registry"].lower()
    market = settlement["market"].lower()
    require(len(raw(registry)) == len(raw(market)) == 20, "bad contract address")
    registration_height, settlement_height = (
        int(registration["block"]),
        int(settlement["block"]),
    )
    require(registration_height > 0 and settlement_height > 0, "bad receipt block")
    return {
        "kind": kind,
        "identifier": _hex(identifier),
        "statementSha256": digest.hex(),
        "registry": {
            "address": registry,
            "before": _state(node, registry, identifier, "registry", registration_height - 1),
            "after": _state(node, registry, identifier, "registry", registration_height),
        },
        "market": {
            "address": market,
            "before": _state(node, market, identifier, "market", settlement_height - 1),
            "after": _state(node, market, identifier, "market", settlement_height),
        },
    }


def _actual(actual, stage: str):
    value = actual["state_root" if stage == "after" else "parent_state_root"]
    block_hash = actual["block_hash" if stage == "after" else "parent_hash"]
    require(
        isinstance(value, str) and isinstance(block_hash, str),
        "missing authenticated state root",
    )
    return {"stateRoot": value.lower(), "blockHash": block_hash.lower()}


def _read(trie_binary: Path, state: dict, name: str) -> bytes:
    key = state["keys"][name]
    proof = state["proof"]
    require(
        proof.get("result", {}).get("at", "").lower() == state["blockHash"].lower(),
        "captured proof block differs",
    )
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json") as handle:
        json.dump({"key": key, "result": proof["result"]}, handle)
        handle.flush()
        value = read_proof(trie_binary, state["stateRoot"], state["blockHash"], key, Path(handle.name))
    if value is None:
        return bytes(32)
    require(len(value) == 32, "present EVM storage value must be exactly 32 bytes")
    return value


def _check_authenticated(bundle, authenticated):
    for role in ("registry", "market"):
        actual = authenticated[role]
        logs = actual.get("logs")
        require(
            isinstance(logs, list)
            and len(logs) == 1
            and bundle[role]["address"].lower() == logs[0]["address"].lower(),
            f"{role} address differs",
        )
        for stage in ("before", "after"):
            observed, expected = bundle[role][stage], _actual(actual, stage)
            require(
                observed["blockHash"].lower() == expected["blockHash"]
                and observed["stateRoot"].lower() == expected["stateRoot"],
                f"{role} {stage} root differs",
            )


def _expected_keys(address: str, identifier: bytes, role: str) -> dict[str, str]:
    slots = (
        {"statement": _map_slot(identifier, 0)}
        if role == "registry"
        else {
            "balances": 0,
            "counters": 1,
            "pendingPreRoot": 2,
            "settled": _map_slot(identifier, 3),
            "risk": 4,
        }
    )
    return {name: evm_storage_key(address, slot) for name, slot in slots.items()}


def _check_keys(bundle, identifier: bytes):
    for role in ("registry", "market"):
        address = bundle[role]["address"]
        expected = _expected_keys(address, identifier, role)
        for stage in ("before", "after"):
            require(bundle[role][stage]["keys"] == expected, f"{role} {stage} keys differ")


def _packed(value: bytes):
    return {
        "usdc": _u64(value, 0),
        "btc": _u64(value, 8),
        "makerUsdc": _u64(value, 16),
        "makerBtc": _u64(value, 24),
    }


def _counters(value: bytes):
    return {
        "used": _u64(value, 0),
        "actionNonce": _u64(value, 8),
        "epoch": _u64(value, 16),
    }


def _risk(value: bytes):
    return {
        "budget": _u64(value, 0),
        "cap": _u64(value, 8),
        "slippageBps": _u64(value, 16),
        "expiresAt": _u64(value, 24),
    }


def verify_state(bundle, registration, settlement, archive, authenticated, trie_binary: Path) -> dict:
    """Verify captured private-market state proofs and return sanitized balances."""
    require(
        trie_binary.is_file() and trie_binary.stat().st_mode & 0o111,
        "trie verifier must be executable",
    )
    kind, identifier, digest = _statement(archive)
    event, before, after = _archive_event(archive)
    require(
        bundle["kind"] == kind
        and raw(bundle["identifier"]) == identifier
        and bundle["statementSha256"] == digest.hex(),
        "bundle statement differs",
    )
    require(
        registration["kind"] == settlement["kind"] == kind
        and registration["transaction"] == settlement["transaction"] == event["txHash"],
        "receipt/job linkage differs",
    )
    require(
        registration["statementSha256"] == settlement["statementSha256"] == digest.hex(),
        "receipt digest differs",
    )
    require(
        registration["registry"].lower()
        == settlement["registry"].lower()
        == bundle["registry"]["address"].lower(),
        "registry linkage differs",
    )
    require(
        settlement["market"].lower() == bundle["market"]["address"].lower(),
        "market linkage differs",
    )
    _check_authenticated(bundle, authenticated)
    _check_keys(bundle, identifier)

    registry_before = _read(trie_binary, bundle["registry"]["before"], "statement")
    registry_after = _read(trie_binary, bundle["registry"]["after"], "statement")
    require(
        registry_before == bytes(32) and registry_after == digest,
        "registry statement is not zero-to-digest",
    )

    states = {}
    for stage in ("before", "after"):
        entry = bundle["market"][stage]
        states[stage] = {
            "balances": _packed(_read(trie_binary, entry, "balances")),
            "counters": _counters(_read(trie_binary, entry, "counters")),
            "pending": _read(trie_binary, entry, "pendingPreRoot"),
            "settled": _read(trie_binary, entry, "settled"),
            "risk": _risk(_read(trie_binary, entry, "risk")),
        }
    pre, post = states["before"], states["after"]
    require(
        pre["settled"] == bytes(32) and post["settled"] == bytes(31) + b"\1",
        "settled mapping is not false-to-true",
    )
    expected_before = {
        "usdc": before["usdc"],
        "btc": before["btc"],
        "makerUsdc": INITIAL_USDC - before["usdc"],
        "makerBtc": TOTAL_BTC - before["btc"],
    }
    expected_after = {
        "usdc": after["usdc"],
        "btc": after["btc"],
        "makerUsdc": INITIAL_USDC - after["usdc"],
        "makerBtc": TOTAL_BTC - after["btc"],
    }
    require(
        pre["balances"] == expected_before and post["balances"] == expected_after,
        "packed market balances differ",
    )
    expected_risk = {key: before[key] for key in ("budget", "cap", "slippageBps", "expiresAt")}
    require(pre["risk"] == post["risk"] == expected_risk, "market risk terms differ")
    require(
        pre["counters"]
        == {
            "used": before["used"],
            "actionNonce": before["actionNonce"],
            "epoch": before["epoch"],
        },
        "pre-state counters differ",
    )
    require(
        post["counters"]
        == {
            "used": after["used"],
            "actionNonce": after["actionNonce"],
            "epoch": after["epoch"],
        },
        "post-state counters differ",
    )
    amount, output = event["amount"], event["output"]
    require(
        post["balances"]["usdc"] == pre["balances"]["usdc"] - amount
        and post["balances"]["btc"] == pre["balances"]["btc"] + output
        and post["balances"]["makerUsdc"] == pre["balances"]["makerUsdc"] + amount
        and post["balances"]["makerBtc"] == pre["balances"]["makerBtc"] - output,
        "market fill differs",
    )
    require(
        settlement.get("balances")
        == {
            "usdc": post["balances"]["usdc"],
            "btc": post["balances"]["btc"],
            "epoch": post["counters"]["epoch"],
            "actionNonce": post["counters"]["actionNonce"],
            "used": post["counters"]["used"],
        }
        and settlement.get("makerBalances")
        == {"usdc": post["balances"]["makerUsdc"], "btc": post["balances"]["makerBtc"]},
        "settlement summary differs from authenticated state",
    )
    if kind == "execution":
        require(
            pre["pending"] == raw(event["preRoot"]) and post["pending"] == bytes(32),
            "execution pending root transition differs",
        )
    else:
        require(
            pre["pending"] == post["pending"] == bytes(32),
            "policy market must not pin a Move root",
        )
    return {
        "balances": {key: post["balances"][key] for key in ("usdc", "btc")},
        "makerBalances": {
            "usdc": post["balances"]["makerUsdc"],
            "btc": post["balances"]["makerBtc"],
        },
        "beforeBalances": {key: pre["balances"][key] for key in ("usdc", "btc")},
        "beforeMakerBalances": {
            "usdc": pre["balances"]["makerUsdc"],
            "btc": pre["balances"]["makerBtc"],
        },
    }
