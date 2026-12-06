# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Publication-specific one-shot transport; not an authorization gate.

The caller must hold the shared signer lock and independently establish all
preconditions and the ordered input digest from verified immutable evidence.
No CLI or sender is provided. Python callers with direct node access can bypass
this wrapper; it is not a sandbox.
"""
import json
import threading
from dataclasses import dataclass

import native_settlement as native

core = native.core
# SHA3-256 of the fixed two-record #205 issuance envelope, independently
# checked against the verified-bundle-derived bytes before any publication.
EXPECTED_ORDERED_INPUTS = bytes.fromhex("47b057eb341ea4e6e2d73b07d56d3bd6b7bd96632354eb0270004b3ea18dc0ea")


@dataclass(frozen=True)
class PublicationContext:
    """Inputs from an independently checked gate; not proof by themselves."""
    ordered_inputs: bytes
    expected_hash: str


def verify_raw(raw_hex, directory, context):
    core.run.check(isinstance(context, PublicationContext)
        and isinstance(context.ordered_inputs, bytes) and len(context.ordered_inputs) == 32
        and context.ordered_inputs == EXPECTED_ORDERED_INPUTS, "invalid publication context")
    core.run.check(directory.resolve() == native.DEPOSIT_EVIDENCE.resolve(), "wrong evidence directory")
    payload = core.run.data("publish(bytes32,uint64,bytes32,uint64,uint8)",
        context.ordered_inputs, 2, bytes(32), 7, 0)
    core.run.check(payload.startswith("0x312daf6d"), "publication selector mismatch")
    intent_bytes = (directory / "publication-a-intent.json").read_bytes()
    intent = json.loads(intent_bytes)
    digest = native.verify_signed_deposit_intent(intent_bytes, signer=core.run.ALITH.address,
        chain_id=42, nonce=4, inbox=native.DEPOSIT_INBOX, value=0,
        calldata=bytes.fromhex(payload[2:]), gas_price=20_000_000_000, gas=10_000_000)
    core.run.check(intent["signed_raw"] == raw_hex and digest == context.expected_hash,
        "publication transaction does not match context")
    return digest


class ReviewedPublicationNode:
    def __init__(self, checked_node, context):
        core.run.check(isinstance(context, PublicationContext), "missing publication context")
        self.__checked_node = checked_node
        self.__context = context
        self.__lock = threading.Lock()

    def batch(self, calls):
        if not any(method == "eth_sendRawTransaction" for method, _ in calls):
            return self.__checked_node.batch(calls)
        with self.__lock:
            context, self.__context = self.__context, None
        core.run.check(context is not None, "publication authorization already consumed")
        core.run.check(len(calls) == 1 and calls[0][0] == "eth_sendRawTransaction"
            and len(calls[0][1]) == 1, "publication mode requires one raw send only")
        verify_raw(calls[0][1][0], self.__checked_node.evidence, context)
        node = self.__checked_node.checked()
        result = node.batch(calls)
        self.__checked_node.checked()
        return result

    def rpc(self, method, *args):
        row, = self.batch([(method, list(args))])
        core.run.check("result" in row, row)
        return row["result"]
