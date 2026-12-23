"""What counts as a proof: a function (statement, nonce, proof) -> bool, and a wrapper that remembers the answers."""

from functools import lru_cache
from hashlib import sha256

# The program that replays a batch in the Move VM: proofs/native-market, and KEY and GUEST_HASH in
# tools/autopilot/native_worker.py. The settlement contract accepts proofs of this one only.
PROGRAM = "0x00851406273fdc93ca000efec792d59fbc20cd1c6dadde825dfed0df00004b5b"
GUEST = "3da5f39a1f36a2812b43f199ec6cb7ceaac924f70bf9ce180a24110f0256bd7f"


def sp1(statement: bytes, number: int, proof: bytes) -> bool:
    """The batch ran exactly as stated, and the proof was made for this task."""
    from . import groth16  # needs py-ecc, which a rehearsal and a simulation do without

    return groth16.nonce(proof) == number and groth16.verify(PROGRAM, statement, proof)


def pretend(statement: bytes, number: int) -> bytes:
    """A stand-in for a proof, so the subnet can be rehearsed without a GPU. Worthless outside a local chain."""
    return (sha256(b"ranvier/pretend/1" + statement + number.to_bytes(32, "big")).digest() * 12)[:356]


def pretended(statement: bytes, number: int, proof: bytes) -> bool:
    return proof == pretend(statement, number)


class Checker:
    """Checking a proof takes about a second, so do it once."""

    def __init__(self, verify=sp1):
        self.verify = lru_cache(maxsize=4096)(verify)

    def __call__(self, statement: bytes, number: int, proof: bytes) -> bool:
        return self.verify(statement, number, proof)
