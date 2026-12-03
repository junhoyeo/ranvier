"""Plan and verify mechanism-zero weights. No signing key or submission API here.

The caller pins the network, SDK, runtime and metadata and authenticates the
archived checkpoint before planning. A queued timelock is not a revealed row.
"""

from __future__ import annotations

import hashlib
import re

from .models import CheckpointManifest

MODULE = "SubtensorModule"
U16_MAX = 65535
# Subtensor v497/v498: rpc_info/metagraph.rs (SelectiveMetagraphIndex).
METAGRAPH_FIELDS = [0, 52, 69]  # netuid, hotkeys by UID, effective total stake by UID


def _address(identity):
    from bittensor.sp_core import ss58_decode, ss58_encode

    if re.fullmatch(r"[0-9a-f]{64}", identity):
        return ss58_encode(bytes.fromhex(identity))
    public = bytes(ss58_decode(identity))
    if len(public) != 32 or ss58_encode(public) != identity:
        raise ValueError("expected raw lowercase public key or canonical Bittensor SS58 hotkey")
    return identity


def _totals(checkpoint, hotkey):
    totals = {}
    seen = set()
    for entry in checkpoint.entries:
        if _address(entry.validator_hotkey) != hotkey:
            raise ValueError("checkpoint entry belongs to another validator")
        miner = _address(entry.miner_hotkey)
        batch = (miner, entry.manifest_digest)
        if batch in seen:
            raise ValueError("duplicate miner/batch score in checkpoint")
        seen.add(batch)
        if not 0 <= entry.score_micro <= 1_000_000:
            raise ValueError("checkpoint score outside bounded utility range")
        if entry.score_micro:
            totals[miner] = totals.get(miner, 0) + entry.score_micro
    if not totals:
        raise ValueError("checkpoint has no positive replay scores")
    return totals


async def stake_eligibility(raw, netuid, hotkey, block_hash, *, for_weights):
    """Use the runtime's inherited alpha plus TAO-weighted inherited root stake."""
    uid = await raw.query(MODULE, "Uids", [netuid, hotkey], block_hash)
    graph = await raw.runtime_call(
        "SubnetInfoRuntimeApi", "get_selective_metagraph", [netuid, METAGRAPH_FIELDS], block_hash
    )
    if (
        uid is None
        or not graph
        or graph["netuid"] != netuid
        or not 0 <= uid < len(graph["hotkeys"])
        or graph["hotkeys"][uid] != hotkey
        or uid >= len(graph["total_stake"])
    ):
        raise ValueError("effective stake not verified for registered validator UID")
    total = graph["total_stake"][uid]
    # Always require positive stake. The runtime exempts the subnet owner's
    # designated hotkey from StakeThreshold, not every hotkey of its coldkey.
    minimum = 1
    if for_weights:
        owner = await raw.query(MODULE, "SubnetOwnerHotkey", [netuid], block_hash)
        threshold = await raw.query(MODULE, "StakeThreshold", [], block_hash)
        if owner != hotkey:
            minimum = max(1, threshold)
    if total < minimum:
        raise ValueError(f"insufficient effective stake: {total} < {minimum}")
    return {"effective_stake_rao": total, "required_stake_rao": minimum}


async def _uids(raw, netuid, addresses, block_hash):
    uids = await raw.query_batch(MODULE, "Uids", [[netuid, key] for key in addresses], block_hash)
    if len(uids) != len(addresses) or None in uids or len(set(uids)) != len(uids):
        raise ValueError("missing or duplicate registered UID for scored miner hotkeys")
    reverse = await raw.query_batch(MODULE, "Keys", [[netuid, uid] for uid in uids], block_hash)
    if reverse != addresses:
        raise ValueError("destination UID does not map back to the scored miner hotkey")
    return uids


def _row(uid, pairs, minimum, max_weight, capacity, subnet_n):
    from bittensor.intents.weights import clip_to_max_weight, normalize

    uids = sorted(pairs)
    if not uids or not 0 <= uids[0] <= uids[-1] < subnet_n:
        raise ValueError("destination UID outside current subnet")
    weights = [pairs[i] for i in uids]
    self_only = uids == [uid]
    if not self_only and max_weight < U16_MAX:
        if len(uids) * max_weight < U16_MAX:
            raise ValueError("too few scored miners to satisfy maximum weight limit")
        weights = clip_to_max_weight(weights, max_weight / U16_MAX)
    uids, values = normalize(uids, weights)
    if len(uids) > capacity or (not self_only and len(uids) < min(minimum, capacity)):
        raise ValueError("quantized weight count outside subnet limits")
    if not self_only and max(values) * U16_MAX > max_weight * sum(values):
        raise ValueError("quantized row exceeds maximum weight limit")
    return uids, values


async def derive_weight_row(raw, checkpoint, hotkey, uid, block_hash):
    """Rebuild scored UIDs and exact u16 weights at the specified chain snapshot."""
    if isinstance(checkpoint, dict):
        checkpoint = CheckpointManifest.from_dict(checkpoint)
    netuid = checkpoint.netuid

    async def query(name):
        return await raw.query(MODULE, name, [netuid], block_hash)

    totals = _totals(checkpoint, hotkey)
    miners = sorted(totals)
    resolved = await _uids(raw, netuid, miners, block_hash)
    by_uid = dict(zip(resolved, miners))
    n = await query("SubnetworkN")
    mode = await query("SubnetEpochConsensus")
    if mode not in ("Null", "Yuma"):
        raise ValueError(f"unsupported consensus: {mode}")
    mechanisms = await query("MechanismCountCurrent")
    if not mechanisms:
        raise ValueError("mechanism zero does not exist")
    capacity = min(n, max(1, 2500 // mechanisms)) if mode == "Null" else n
    uids, weights = _row(
        uid,
        {i: totals[key] for i, key in by_uid.items()},
        await query("MinAllowedWeights"),
        await query("MaxWeightsLimit"),
        capacity,
        n,
    )
    return {
        "netuid": netuid,
        "mechanism": 0,
        "checkpoint_digest": checkpoint.digest,
        "uids": uids,
        "weights": weights,
        "miner_hotkeys": [by_uid[i] for i in uids],
        "mechanism_count": mechanisms,
        "consensus": mode,
    }


def _check_update_window(required_version, version_key, last_update, rate, height):
    if not required_version <= version_key < 2**64:
        raise ValueError(f"weights version key {version_key} incompatible with minimum {required_version}")
    if last_update and height - last_update < rate:
        raise ValueError("weights rate limit")


def _check_timelock_mode(mode):
    # Null has cross-mechanism eviction/replacement rules in enqueue_null_timelock.
    if mode != "Yuma":
        raise ValueError("only Yuma timelocked weight queues are supported")


async def prepare_weights(raw, checkpoint, hotkey, uid, block_hash, block_number, *, version_key=0):
    """Return SDK CallBytes and JSON evidence; never sign, broadcast, or invent extra miners."""
    if isinstance(checkpoint, dict):
        checkpoint = CheckpointManifest.from_dict(checkpoint)
    netuid = checkpoint.netuid
    if not 0 < netuid <= U16_MAX or checkpoint.version != 1:
        raise ValueError("weights require a v1 checkpoint on a non-root subnet")

    async def query(name, params=None):
        return await raw.query(MODULE, name, [netuid] if params is None else params, block_hash)

    if await query("Uids", [netuid, hotkey]) != uid or await query("Keys", [netuid, uid]) != hotkey:
        raise ValueError("validator UID changed")
    permits = await query("ValidatorPermit")
    if not 0 <= uid < len(permits) or permits[uid] is not True:
        raise ValueError("validator permit required")
    required_version = await query("WeightsVersionKey")
    updates = await query("LastUpdate")
    if uid >= len(updates):
        raise ValueError("missing last update")
    _check_update_window(
        required_version, version_key, updates[uid], await query("WeightsSetRateLimit"), block_number
    )
    details = await derive_weight_row(raw, checkpoint, hotkey, uid, block_hash)
    details["version_key"] = version_key
    uids, weights = details["uids"], details["weights"]
    mode = details["consensus"]
    params = {"netuid": netuid, "mecid": 0}
    enabled = await query("CommitRevealWeightsEnabled")
    if type(enabled) is not bool:
        raise ValueError("unknown commit-reveal setting")
    if enabled:
        _check_timelock_mode(mode)
        import bittensor_core
        from bittensor.sp_core import ss58_decode
        from bittensor.intents.weights import DEFAULT_COMMIT_REVEAL_VERSION

        version = await query("CommitRevealWeightsVersion", [])
        if version != DEFAULT_COMMIT_REVEAL_VERSION:
            raise ValueError(f"unsupported timelock version {version}")
        epoch = await query("SubnetEpochIndex")
        # Avoid replacing or duplicating this validator's queued operation. The
        # runtime can place a fire-block commit at epoch + 1 via its lookahead.
        for candidate in (epoch, epoch + 1):
            queued = await query("TimelockedWeightCommits", [netuid, candidate])
            if any(record[0] == hotkey for record in queued):
                raise ValueError("validator already has a timelock in this epoch queue")
        if not await query("MaxTimelockedCommitsPerHotkey"):
            raise ValueError("subnet allows no pending weight commits")
        commit, reveal_round = bittensor_core.get_encrypted_commit_v2(
            uids=uids,
            weights=weights,
            version_key=version_key,
            last_epoch_block=await query("LastEpochBlock"),
            pending_epoch_at=await query("PendingEpochAt"),
            subnet_epoch_index=epoch,
            tempo=await query("Tempo"),
            blocks_since_last_step=await query("BlocksSinceLastStep"),
            current_block=block_number,
            subnet_reveal_period_epochs=await query("RevealPeriodEpochs"),
            block_time=await raw.get_constant("Aura", "SlotDuration", block_hash) / 1000,
            hotkey=bytes(ss58_decode(hotkey)),
        )
        if len(commit) > 5000:  # v497/v498 YUMA_COMMIT_SIZE_BYTES
            raise ValueError("timelocked weight ciphertext exceeds subnet byte limit")
        method = "commit_timelocked_mechanism_weights"
        params.update(commit=commit, reveal_round=reveal_round, commit_reveal_version=version)
        details.update(
            reveal_round=reveal_round,
            ciphertext_blake2b256=hashlib.blake2b(bytes(commit), digest_size=32).hexdigest(),
        )
    else:
        method = "set_mechanism_weights"
        params.update(dests=uids, weights=weights, version_key=version_key)
    details["method"] = method
    return await raw.compose_call(MODULE, method, params, block_hash), details


async def check_weights(raw, checkpoint, hotkey, uid, details, inclusion_hash, inclusion_height):
    """Check exact storage in finalized inclusion state after the caller verifies dispatch."""
    if isinstance(checkpoint, dict):
        checkpoint = CheckpointManifest.from_dict(checkpoint)
    netuid = checkpoint.netuid
    if details["checkpoint_digest"] != checkpoint.digest or details["netuid"] != netuid:
        raise ValueError("weight plan does not match checkpoint")
    if await raw.query(MODULE, "Keys", [netuid, uid], inclusion_hash) != hotkey:
        raise ValueError("validator changed at inclusion")
    uids = await _uids(raw, netuid, details["miner_hotkeys"], inclusion_hash)
    if uids != details["uids"]:
        raise ValueError("scored miner UID changed at inclusion")
    if details["method"] == "set_mechanism_weights":
        row = await raw.query(MODULE, "Weights", [netuid, uid], inclusion_hash)
        expected = list(zip(uids, details["weights"]))
        if list(map(tuple, row)) != expected:
            raise ValueError("finalized weights differ from planned UIDs or values")
        return {"status": "weights_applied", "row": [list(pair) for pair in expected]}
    if details["method"] != "commit_timelocked_mechanism_weights":
        raise ValueError("unknown weight plan method")
    _check_timelock_mode(await raw.query(MODULE, "SubnetEpochConsensus", [netuid], inclusion_hash))
    epoch = await raw.query(MODULE, "SubnetEpochIndex", [netuid], inclusion_hash)
    for candidate in (epoch, epoch + 1):
        queued = await raw.query(MODULE, "TimelockedWeightCommits", [netuid, candidate], inclusion_hash)
        for signer, block, cipher, reveal_round in queued:
            if (signer, block, reveal_round) != (hotkey, inclusion_height, details["reveal_round"]):
                continue
            if _cipher_hash(cipher) == details["ciphertext_blake2b256"]:
                return {
                    "status": "commit_queued_not_revealed",
                    "epoch": candidate,
                    "reveal_round": reveal_round,
                    "ciphertext_blake2b256": details["ciphertext_blake2b256"],
                }
    raise ValueError("exact finalized timelocked weight commit not found")


def _cipher_hash(cipher):
    data = bytes.fromhex(cipher.removeprefix("0x")) if isinstance(cipher, str) else bytes(cipher)
    return hashlib.blake2b(data, digest_size=32).hexdigest()


async def verify_revealed_row(raw, cp, hotkey, uid, details, block_hash, block_height):
    """Verify auto-reveal at an exact finalized block, not merely a matching row.

    Caller verifies the checkpoint and commit extrinsics and populates the
    commit height/round/ciphertext hash from that evidence. The reveal event
    itself names only the mechanism and hotkey, so it cannot identify which
    ciphertext was opened if that hotkey had multiple pending commits.
    """
    if isinstance(cp, dict):
        cp = CheckpointManifest.from_dict(cp)
    if (
        details["method"] != "commit_timelocked_mechanism_weights"
        or details["netuid"] != cp.netuid
        or details["checkpoint_digest"] != cp.digest
        or not details["commit_height"] < block_height
    ):
        raise ValueError("expected verified earlier timelocked commit for this checkpoint")
    events = await raw.get_events(block_hash)

    def matches(record, name, args):
        event = record["event"]
        return event["module_id"] == MODULE and event["event_id"] == name and tuple(event["attributes"]) == args

    sets = [i for i, item in enumerate(events) if matches(item, "WeightsSet", (cp.netuid, uid))]
    reveals = [
        i for i, item in enumerate(events) if matches(item, "TimelockedWeightsRevealed", (cp.netuid, hotkey))
    ]
    if (
        len(sets) != 1
        or reveals != [sets[0] + 1]
        or any(
            events[i]["phase"] != "Initialization" or events[i]["extrinsic_idx"] is not None
            for i in sets + reveals
        )
    ):
        raise ValueError("matching row alone is insufficient: missing or ambiguous auto-reveal events")

    # The v497/v498 reveal hook pops the queue before extrinsics execute. At
    # the parent it must have held this exact commit and no other candidate.
    header = await raw.rpc_request("chain_getHeader", [block_hash])
    parent = header["parentHash"]
    for block in (parent, block_hash):
        _check_timelock_mode(await raw.query(MODULE, "SubnetEpochConsensus", [cp.netuid], block))
        if (
            await raw.query(MODULE, "Keys", [cp.netuid, uid], block) != hotkey
            or await _uids(raw, cp.netuid, details["miner_hotkeys"], block) != details["uids"]
        ):
            raise ValueError("source or destination UID changed at reveal")
    queues = await raw.query_map(MODULE, "TimelockedWeightCommits", [cp.netuid], parent)
    own = [
        (epoch, b, _cipher_hash(cipher), r)
        async for epoch, queue in queues
        for signer, b, cipher, r in queue
        if signer == hotkey
    ]
    expected = (details["commit_height"], details["ciphertext_blake2b256"], details["reveal_round"])
    if len(own) != 1 or own[0][1:] != expected:
        raise ValueError("cannot attribute reveal: sole pending parent commit did not match")
    queue_after = await raw.query(MODULE, "TimelockedWeightCommits", [cp.netuid, own[0][0]], block_hash)
    if any(
        (b, _cipher_hash(cipher), r) == expected for signer, b, cipher, r in queue_after if signer == hotkey
    ):
        raise ValueError("commit still present after claimed reveal")
    row = await raw.query(MODULE, "Weights", [cp.netuid, uid], block_hash)
    if list(map(tuple, row)) != list(zip(details["uids"], details["weights"])):
        raise ValueError("revealed weight row differs from checkpoint scores")
    return {
        "status": "timelocked_weights_revealed",
        "row": [list(pair) for pair in row],
        "reveal_event_index": reveals[0],
        "ciphertext_blake2b256": expected[1],
        "reveal_round": expected[2],
    }
