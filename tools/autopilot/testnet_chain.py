# SPDX-License-Identifier: AGPL-3.0-or-later
"""Operator-posted credit balances for a disposable Anvil network, never an escrow."""

from contextlib import contextmanager
import json
import logging

from eth_abi import encode
from engine import require
from native_engine import KINDS, Market
from native_escrow import _Anvil, _artifact, _receipt_view, _rpc, call_data, raw


class LocalChainMarket(Market):
    """Move executes the order. Anvil mirrors committed outcomes in ledger order.

    Journal transaction intents before submission so a timeout never becomes a
    second transfer. A failed publication is shown as pending; retries use the
    same event ID. Never advertise this as a proven or redeemable settlement.
    """

    def __init__(self, data, *, port, capacity):
        rpc = f"http://127.0.0.1:{port}"
        self.chain = _Anvil(rpc)
        require(
            _rpc(rpc, "web3_clientVersion").lower().startswith("anvil/"),
            "Use local Anvil only",
        )
        self.artifact = _artifact("LocalTestMarket")
        self.confirmed = {}
        self.cursor = 0
        super().__init__(data, capacity=capacity, escrow=False)
        try:
            args = [
                raw(self.instance),
                raw(self.config["genesisRoot"]),
                self.config["genesisVersion"],
            ]
            payload = raw(self.artifact["bytecode"]["object"]) + encode(
                ["bytes32", "bytes32", "uint64"], args
            )
            deployment = self.chain.send(payload, self.data / "credit-ledger.json")
            self.contract = deployment["contractAddress"]
            require(
                self.read("instance")[0] == raw(self.instance),
                "Wrong test ledger instance",
            )
            require(
                self.read("operator")[0].lower() == self.chain.account.address.lower(),
                "Wrong operator",
            )
            self.publish()
        except BaseException:
            self.close()
            raise

    def read(self, name, *args):
        return self.chain.call(self.contract, self.artifact, name, args)

    def publish(self):
        with self.lock:
            batch = self.conn.execute(
                "SELECT id,payload FROM events WHERE id>? ORDER BY id", (self.cursor,)
            ).fetchall()
            for index, payload in batch:
                event = json.loads(payload)
                owner, before, after = event["owner"], event["before"], event["after"]
                seed = index == 1 and owner == self.maker
                kind = 7 if seed else KINDS.get(event["type"], 6)
                prior = (0, 0) if seed else (before["usdc"], before["btc"])
                current = (0, 0) if seed else (after["usdc"], after["btc"])
                args = [
                    index,
                    event["parentVersion"],
                    event["preRoot"],
                    event["postRoot"],
                    event["txHash"],
                    owner,
                    kind,
                    event["ok"],
                    *prior,
                    *current,
                ]
                receipt = self.chain.send(
                    call_data(self.artifact, "record", args),
                    self.data / f"event-{index}.json",
                    to=self.contract,
                )
                require(
                    self.read("transactions", index)[0] == raw(event["txHash"])
                    and self.read("headVersion")[0] == event["parentVersion"] + 1
                    and self.read("headRoot")[0] == raw(event["postRoot"])
                    and self.read("balances", owner) == current,
                    "Anvil record does not match the Move result",
                )
                self.confirmed[index] = {
                    **_receipt_view(receipt),
                    "chainId": 31337,
                    "contract": self.contract,
                    "moveHash": event["txHash"],
                    "usdc": current[0],
                    "btc": current[1],
                }
                self.cursor = index

    def _public_event(self, row):
        event = super()._public_event(row)
        return {**event, "localChain": self.confirmed.get(row["id"])}

    def _admit(self, owner, *, risk=True):
        if risk:
            require(
                self.cursor == self.ledger()["version"] - self.config["genesisVersion"],
                "Waiting for the local chain to catch up",
            )
        return super()._admit(owner, risk=risk)

    def _flush(self):
        try:
            self.publish()
        except Exception:
            logging.exception("Local chain record pending; new trading paused")

    @contextmanager
    def write(self):
        # Publish only committed Move events. Hold the same writer lock until
        # the chain readback finishes, even for two orders due in one tick.
        with self.lock:
            with super().write():
                yield
            if (
                hasattr(self, "contract")
                and self.cursor
                < self.ledger()["version"] - self.config["genesisVersion"]
            ):
                self._flush()

    def tick(self):
        # A transient RPC error should recover even when no wallet is online.
        self._flush()
        super().tick()
