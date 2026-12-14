"""Exercise weight readback decisions on in-memory snapshots. No network or finality is simulated."""

import asyncio
import hashlib

import pytest

from ranvier.models import ZERO_DIGEST, CheckpointEntry, CheckpointManifest
from ranvier.testnet_weights import check_weights, verify_revealed_row

NET, UID, HOTKEY = 7, 3, "test-validator"
MINER, DEST = "test-miner", 5
ROW = [(DEST, 65_535)]
CIPHER = b"test ciphertext"
CIPHER_HASH = hashlib.blake2b(CIPHER, digest_size=32).hexdigest()
QUEUED = (HOTKEY, 100, CIPHER, 42)  # signer, inclusion height, ciphertext, reveal round
DIRECT, TIMELOCK = "set_mechanism_weights", "commit_timelocked_mechanism_weights"


def event(name, subject):
    return {
        "phase": "Initialization",
        "extrinsic_idx": None,
        "event": {"module_id": "SubtensorModule", "event_id": name, "attributes": [NET, subject]},
    }


class Readback:
    """Answer storage reads at explicit blocks; unknown blocks and keys fail the test."""

    def __init__(self):
        self.blocks = {
            block: {
                "Keys": {(NET, UID): HOTKEY, (NET, DEST): MINER},
                "Uids": {(NET, MINER): DEST},
                "SubnetEpochConsensus": {(NET,): "Yuma"},
            }
            for block in ("inclusion", "parent", "reveal")
        }
        self.blocks["inclusion"].update({
            "SubnetEpochIndex": {(NET,): 11},
            "TimelockedWeightCommits": {(NET, 11): [], (NET, 12): [QUEUED]},
            "Weights": {(NET, UID): ROW},
        })
        self.blocks["parent"]["TimelockedWeightCommits"] = {(NET, 12): [QUEUED]}
        self.blocks["reveal"].update({"TimelockedWeightCommits": {(NET, 12): []}, "Weights": {(NET, UID): ROW}})
        self.events = [event("WeightsSet", UID), event("TimelockedWeightsRevealed", HOTKEY)]

    async def query(self, module, name, params, block):
        assert module == "SubtensorModule"
        return self.blocks[block][name][tuple(params)]

    async def query_batch(self, module, name, params, block):
        return [await self.query(module, name, key, block) for key in params]

    async def query_map(self, module, name, params, block):
        assert (module, name, params, block) == ("SubtensorModule", "TimelockedWeightCommits", [NET], "parent")

        async def rows():
            for (net, epoch), queue in self.blocks[block][name].items():
                if net == NET:
                    yield epoch, queue

        return rows()

    async def get_events(self, block):
        assert block == "reveal"
        return self.events

    async def rpc_request(self, method, params):
        assert (method, params) == ("chain_getHeader", ["reveal"])
        return {"parentHash": "parent"}


@pytest.fixture
def planned():
    entry = CheckpointEntry(ZERO_DIGEST, ZERO_DIGEST, MINER, HOTKEY, 1_000_000, ZERO_DIGEST)
    cp = CheckpointManifest(NET, 1, 1, ZERO_DIGEST, ZERO_DIGEST, (entry,), 1)
    plan = {"netuid": NET, "checkpoint_digest": cp.digest, "uids": [DEST], "weights": [65_535], "miner_hotkeys": [MINER]}
    return cp, plan


def at_inclusion(state, planned, method):
    cp, data = planned
    plan = dict(data, method=method)
    if method == TIMELOCK:
        plan.update(reveal_round=42, ciphertext_blake2b256=CIPHER_HASH)
    return asyncio.run(check_weights(state, cp, HOTKEY, UID, plan, "inclusion", 100))


def at_reveal(state, planned):
    cp, data = planned
    plan = dict(data, method=TIMELOCK, commit_height=100, reveal_round=42, ciphertext_blake2b256=CIPHER_HASH)
    return asyncio.run(verify_revealed_row(state, cp, HOTKEY, UID, plan, "reveal", 130))


def test_direct_set_requires_the_planned_row(planned):
    state = Readback()
    assert at_inclusion(state, planned, DIRECT) == {"status": "weights_applied", "row": [[DEST, 65_535]]}
    state.blocks["inclusion"]["Weights"][(NET, UID)] = [(DEST, 1)]
    with pytest.raises(ValueError, match="weights differ"):
        at_inclusion(state, planned, DIRECT)


def test_timelock_inclusion_is_only_a_queue_readback(planned):
    state = Readback()  # A matching weight row is also readable at inclusion.
    assert at_inclusion(state, planned, TIMELOCK) == {
        "status": "commit_queued_not_revealed", "epoch": 12, "reveal_round": 42, "ciphertext_blake2b256": CIPHER_HASH,
    }
    state.blocks["inclusion"]["TimelockedWeightCommits"][(NET, 12)] = [(HOTKEY, 100, b"different", 42)]
    with pytest.raises(ValueError, match="exact finalized timelocked weight commit not found"):
        at_inclusion(state, planned, TIMELOCK)


def test_auto_reveal_checks_the_parent_and_the_reveal_block(planned):
    assert at_reveal(Readback(), planned) == {
        "status": "timelocked_weights_revealed", "row": [[DEST, 65_535]], "reveal_event_index": 1,
        "reveal_round": 42, "ciphertext_blake2b256": CIPHER_HASH,
    }


@pytest.mark.parametrize("case, reason", [
    ("no events", "matching row alone is insufficient"),
    ("extrinsic event", "matching row alone is insufficient"),
    ("ambiguous parent queue", "cannot attribute reveal"),
    ("still queued", "commit still present"),
    ("different row", "revealed weight row differs"),
])
def test_auto_reveal_refuses_incomplete_readback(planned, case, reason):
    state = Readback()
    if case == "no events":
        state.events.clear()
    elif case == "extrinsic event":
        state.events[1].update(phase="ApplyExtrinsic", extrinsic_idx=0)
    elif case == "ambiguous parent queue":
        state.blocks["parent"]["TimelockedWeightCommits"][(NET, 12)].append((HOTKEY, 101, b"another", 43))
    elif case == "still queued":
        state.blocks["reveal"]["TimelockedWeightCommits"][(NET, 12)].append(QUEUED)
    elif case == "different row":
        state.blocks["reveal"]["Weights"][(NET, UID)] = [(DEST, 1)]
    with pytest.raises(ValueError, match=reason):
        at_reveal(state, planned)
