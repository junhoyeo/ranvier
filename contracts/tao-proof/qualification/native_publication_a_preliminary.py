# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A publication preliminary byte checks, not an authenticated verifier.

No network, signing, proof generation or submission. Do not use the diagnostic
functions as evidence: their inputs are claims. Use the separate offline
verifier, which treats justified contract-stored timestamp as authoritative
under the pinned runtime and contract bytecode; it does not independently bind
that timestamp to an Ethereum header.
"""
import hashlib
import private_settlement as core
import native_deposit_outcome as outcome
import encode as wire


def candidate(publication, expected_ordered, prefix_heights, accepted_head, slots):
    """Check a claimed record and seven claimed slot values; no proof is checked."""
    check=core.run.check
    check(type(publication["chain_id"]) is int and publication["chain_id"] == 42
        and publication["inbox"].lower() == outcome.INBOX.lower()
        and publication["ordered_inputs"].removeprefix("0x").lower() == expected_ordered.hex()
        and expected_ordered != bytes(32) and publication["predecessor"].removeprefix("0x") == "00"*32
        and accepted_head == bytes(32) and publication["epoch"] == core.EPOCH
        and publication["mode"] == 0 and publication["input_count"] == 2
        and publication["visible_count"] == publication["eligible_count"] == 2,
        "wrong publication context")
    height=publication["height"]
    check(type(height) is int and height >= core.MATURITY
        and type(publication["timestamp"]) is int and 0 <= publication["timestamp"] < 2**64
        and publication["cutoff"] == height-core.MATURITY
        and len(prefix_heights) == 2 and all(type(n) is int and 0 < n <= publication["cutoff"] for n in prefix_heights)
        and prefix_heights[0] < prefix_heights[1], "invalid publication height, timestamp or cutoff")
    pub_id=wire.publication_id(42,outcome.INBOX,"0x"+core.INSTANCE.hex(),publication)
    expected_words=core.publication_words(publication)
    check(len(slots) == 7 and all(actual == (None if expected == bytes(32) else expected)
        for actual,expected in zip(slots,expected_words)), "publication slot mismatch")
    return {"scope":"UNVERIFIED claimed publication values only; not proof or chain authority",
        "publication_id":"0x"+pub_id.hex(),
        "storage_keys":core.inbox_publication_keys(outcome.INBOX,"0x"+pub_id.hex()),
        "timestamp_claim":publication["timestamp"]}


def check_journal(intent_bytes, ordered):
    """Offline signed publish intent check. This is not inclusion or authority."""
    import native_settlement as native
    calldata=bytes.fromhex(core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",
        ordered,2,bytes(32),core.EPOCH,0)[2:])
    return native.verify_signed_deposit_intent(intent_bytes,signer=core.run.ALITH.address,chain_id=42,
        nonce=4,inbox=outcome.INBOX,value=0,calldata=calldata,gas_price=20_000_000_000,gas=10_000_000)


def verify_publication(*args,**kwargs):
    raise RuntimeError("preliminary checks do not verify evidence; use native_publication_a_verify")
