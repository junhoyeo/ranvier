# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""One-shot native deposit transport; this is not an authorization gate.

The caller must establish the context from independently reviewed evidence and
hold the signer flock. No CLI uses this wrapper. Python callers with access to
the underlying CheckedNode can bypass this wrapper; it is not a sandbox.
"""
import threading

import native_settlement as native


class ReviewedDepositNode:
    def __init__(self, checked_node, context):
        native.core.run.check(isinstance(context, native.DepositAuthorizationContext),
            "missing deposit authorization context")
        self.__checked_node = checked_node
        self.__context = context
        self.__lock = threading.Lock()

    def batch(self, calls):
        if not any(method == "eth_sendRawTransaction" for method, _ in calls):
            return self.__checked_node.batch(calls)
        # Consume even on validation or transport failure. Uncertain submission
        # must be resolved read-only; this object never retries a send.
        with self.__lock:
            context, self.__context = self.__context, None
        native.core.run.check(context is not None, "deposit authorization already consumed")
        native.core.run.check(len(calls) == 1 and calls[0][0] == "eth_sendRawTransaction"
            and len(calls[0][1]) == 1, "deposit mode requires one raw send only")
        native.verify_dev_raw(calls[0][1][0], self.__checked_node.evidence, deposit_context=context)
        transport = self.__checked_node.checked()
        rows = transport.batch(calls)
        self.__checked_node.checked()
        return rows

    def rpc(self, method, *args):
        row, = self.batch([(method, list(args))])
        native.core.run.check("result" in row, row)
        return row["result"]
