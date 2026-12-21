# SPDX-License-Identifier: AGPL-3.0-or-later
"""Native Market authorization, quote units, and the explicitly separate test oracle."""

import json
import re
import struct
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_typed_data
from eth_keys import keys
from eth_keys.exceptions import BadSignature, ValidationError
from eth_utils import keccak

from engine import DOMAIN, TERMS, USDC, Invalid, encoded, hexword, require, uint

DOMAIN_NAME = "Ranvier Native Market"
PAIR = "Ranvier tUSDC/tBTC 0.05%"
NATIVE_TERMS = TERMS[:7] + (("dailyUSDC", "uint64"),) + TERMS[7:]
WITHDRAW = (
    ("owner", "address"),
    ("vaultModule", "bytes32"),
    ("usdc", "uint64"),
    ("btc", "uint64"),
    ("nonce", "uint64"),
    ("expiresAt", "uint64"),
)


def _typed(instance, primary, fields, message):
    schema = (("EIP712Domain", DOMAIN), (primary, fields))
    return {
        "domain": {"name": DOMAIN_NAME, "version": "1", "chainId": 1, "salt": instance},
        "primaryType": primary,
        "types": {k: [{"name": n, "type": t} for n, t in columns] for k, columns in schema},
        "message": message,
    }


def mandate(state, terms, expires, now):
    owner = state["owner"]
    require(terms.get("owner") == owner, "The session selects the vault")
    action = terms.get("action")
    require(action in ("Grant", "Revoke"), "Invalid control operation")
    if action == "Revoke":
        require(state["enabled"], "No active mandate to revoke")
    budget = uint(terms.get("budget"), "budget", 1, 20_000)
    cap = uint(terms.get("cap"), "cap", 1, budget)
    daily = uint(terms.get("daily"), "daily cap", cap, budget)
    if action == "Grant":
        require(budget * USDC <= state["usdc"], "Deposit sufficient tUSDC before granting")
    return _typed(
        state["instance"],
        "Mandate",
        NATIVE_TERMS,
        {
            "owner": owner,
            "agent": state["agent"],
            "vaultModule": hexword("5a17"),
            "action": action,
            "market": PAIR,
            "budgetUSDC": budget,
            "perTradeUSDC": cap,
            "dailyUSDC": daily,
            "slippageBps": uint(terms.get("slippageBps"), "slippage", 0, 500),
            "expiresAt": uint(expires, "expiry", now + 1, now + 168 * 3600),
            "nonce": state["nonce"],
        },
    )


def withdrawal(state, terms, expires, now):
    usdc = uint(terms.get("usdc"), "withdrawal tUSDC", 0, state["usdc"])
    btc = uint(terms.get("btc"), "withdrawal tBTC", 0, state["btc"])
    require(usdc or btc, "Choose a nonzero withdrawal")
    return _typed(
        state["instance"],
        "Withdraw",
        WITHDRAW,
        {
            "owner": state["owner"],
            "vaultModule": hexword("5a17"),
            "usdc": usdc,
            "btc": btc,
            "nonce": state["withdrawNonce"],
            "expiresAt": uint(expires, "expiry", now + 1, now + 600),
        },
    )


def signed_request(state, body, now, *, withdraw=False):
    typed, signature = body.get("typedData"), body.get("signature")
    require(isinstance(typed, dict) and isinstance(typed.get("message"), dict), "Missing signed message")
    require(
        isinstance(signature, str) and re.fullmatch(r"0x[0-9a-fA-F]{130}", signature), "Invalid signature"
    )
    msg = typed["message"]
    expires = msg.get("expiresAt")
    if withdraw:
        canonical = withdrawal(state, msg, expires, now)
        request = {"op": "native_withdraw", "usdc": msg["usdc"], "btc": msg["btc"]}
    else:
        terms = dict(
            owner=msg.get("owner"),
            action=msg.get("action"),
            budget=msg.get("budgetUSDC"),
            cap=msg.get("perTradeUSDC"),
            daily=msg.get("dailyUSDC"),
            slippageBps=msg.get("slippageBps"),
        )
        canonical = mandate(state, terms, expires, now)
        request = {"op": "native_" + terms.pop("action").lower(), **terms}
    require(encoded(canonical) == encoded(typed), "Stale, substituted or cross-profile signature")
    try:
        signer = Account.recover_message(encode_typed_data(full_message=canonical), signature=signature)
    except (BadSignature, ValidationError, ValueError, TypeError):
        raise Invalid("Invalid authorization") from None
    require(signer.lower() == state["owner"], "Signature does not belong to this owner")
    # The VM independently checks the full signed payload and advances its own nonce.
    return dict(request, nonce=msg["nonce"], signature=signature, expiresAt=expires)


def minimum(amount, price, slippage):
    divisor = 100 * price
    return (amount * (10_000 - slippage) + divisor - 1) // divisor


def price_digest(instance, round_id, observed, price):
    return keccak(
        b"RanvierPriceV1" + bytes.fromhex(instance[2:]) + struct.pack("<QQQ", round_id, observed, price)
    )


# The local pools open at this tUSDC per tBTC. See PRICE_* in native_market.move.
OPENING_PRICE = 45_000


def test_reports(keys, instance, round_id, now, price=OPENING_PRICE):
    digest = price_digest(instance, round_id, now, price)
    signatures = ["0x" + Account.unsafe_sign_hash(digest, key).signature.hex() for key in keys]
    return dict(round=round_id, observed=now, prices=[price] * len(keys), signatures=signatures)


def verified_reports(report, instance, reporters, previous, now):
    require(
        isinstance(report, dict) and set(report) == {"prices", "signatures", "round", "observed"},
        "Bad oracle packet",
    )
    rid = uint(report["round"], "price round", previous + 1)
    observed = uint(report["observed"], "price timestamp", now - 60, now)
    prices, signatures = report["prices"], report["signatures"]
    require(
        isinstance(prices, list)
        and isinstance(signatures, list)
        and 2 <= len(prices) <= 3
        and len(prices) == len(signatures),
        "Need two or three independent reports",
    )
    voters = set()
    for value, sig in zip(prices, signatures):
        price = uint(value, "reference price", 1)
        require(isinstance(sig, str) and re.fullmatch("0x[0-9a-fA-F]{130}", sig), "Invalid price signature")
        signature = bytes.fromhex(sig[2:])
        require(signature[-1] in (27, 28), "Invalid recovery id")
        try:
            normalized = keys.Signature(signature[:-1] + bytes([signature[-1] - 27]))
            who = normalized.recover_public_key_from_msg_hash(
                price_digest(instance, rid, observed, price)
            ).to_address()
        except (BadSignature, ValidationError, ValueError) as exc:
            raise Invalid("Invalid price signature") from exc
        require(who in reporters and who not in voters, "Unknown or repeated oracle")
        voters.add(who)
    ordered = sorted(prices)
    require((ordered[-1] - ordered[0]) * 100 <= ordered[0], "Price sources disagree")
    return ordered[1] if len(ordered) == 3 else sum(ordered) // 2


def read_reports(source: Path):
    require(source.is_file() and not source.is_symlink() and source.stat().st_size <= 4096, "No fresh prices")
    return json.loads(source.read_text())
