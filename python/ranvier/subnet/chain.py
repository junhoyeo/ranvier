"""The Bittensor side: who is registered, and the weights that decide how miners are paid."""

from __future__ import annotations

import asyncio
import logging
import threading
import time

import bittensor
from bittensor._generated.storage import SubtensorModule as st
from bittensor.intents import SetWeights


class Chain:
    """Blocking access to one subnet over a single connection, which lives on its own thread."""

    def __init__(self, network: str, netuid: int):
        self.netuid, self.loop = netuid, asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()
        self.client = bittensor.Client(network)
        self.wait(self.client.connect())
        self._members, self._read, self._reading = self.read_members(), time.monotonic(), threading.Lock()

    def wait(self, work):
        return asyncio.run_coroutine_threadsafe(work, self.loop).result(300)

    def query(self, item, *params):
        return self.wait(self.client.query(item, list(params)))

    def read_members(self) -> dict[str, int]:
        """Registered hotkeys and their UIDs."""
        rows = self.wait(self.client.query_map(st.Keys, [self.netuid]))
        return {str(hotkey): int(uid) for uid, hotkey in rows}

    def members(self) -> dict[str, int]:
        """The same from memory. It is read again in the background every minute, so a slow chain holds up nobody."""

        def refresh():
            try:
                self._members = self.read_members()
            except Exception as error:
                logging.warning("Keeping the last list of registered hotkeys: %s", error)
            finally:
                self._reading.release()

        if time.monotonic() - self._read > 60 and self._reading.acquire(blocking=False):
            self._read = time.monotonic()
            threading.Thread(target=refresh, daemon=True).start()
        return self._members

    def execute(self, intent, wallet, **options):
        return self.wait(self.client.execute(intent, wallet, **options)).raise_for_failure()

    def set_weights(self, wallet, shares: dict[str, float]) -> dict[int, float]:
        """Pay each hotkey its share. What is missing to 1 goes to the subnet owner's hotkey, where the chain burns it."""
        members = self.read_members()
        burn = members[str(self.query(st.SubnetOwnerHotkey, self.netuid))]
        weights = {members[hotkey]: share for hotkey, share in shares.items() if hotkey in members}
        rest = 1 - sum(weights.values())
        if rest > 1e-9:
            weights[burn] = weights.get(burn, 0) + rest
        self.execute(SetWeights(netuid=self.netuid, weights=weights), wallet)
        return weights
