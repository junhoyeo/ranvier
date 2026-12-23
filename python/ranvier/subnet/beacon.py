"""drand's public randomness: a new 32-byte value every three seconds that nobody can predict or choose."""

from functools import lru_cache
from hashlib import sha256
import json
import time
from urllib.request import urlopen

from .ledger import published

CHAIN = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
RELAYS = ("https://api2.drand.sh", "https://api3.drand.sh", "https://drand.cloudflare.com", "https://api.drand.sh")


class Unavailable(RuntimeError):
    pass


@lru_cache(maxsize=4096)
def randomness(number: int, patience: float = 30) -> bytes:
    """One round's value, from whichever relay answers first. Waits for a round that is about to be published."""
    time.sleep(max(0.0, min(patience, published(number) - time.time())))
    until = time.monotonic() + patience
    while True:
        for relay in RELAYS:
            try:
                with urlopen(f"{relay}/{CHAIN}/public/{number}", timeout=5) as reply:
                    pulse = json.loads(reply.read(4096))
                value = sha256(bytes.fromhex(pulse["signature"])).digest()
                if pulse["round"] == number and value.hex() == pulse.get("randomness", value.hex()):
                    return value
            except (OSError, ValueError, KeyError):
                continue
        if time.monotonic() > until:
            raise Unavailable(f"no relay has round {number}")
        time.sleep(0.5)
