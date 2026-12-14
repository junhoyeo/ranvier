"""Issue #4 operator acceptance on the single reviewed Bittensor Testnet."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import re
import sys

from .models import CanonicalizationError, CheckpointManifest, ValidationError, parse_reference_json

ENDPOINT = "wss://test.finney.opentensor.ai:443"
GENESIS = "0x8f9cf856bf558a14440e75569c9e58594757048d7b3a84b5d25f6bd978263105"
METADATA = {
    497: "1ffb59d86a20e91a229149a8a1a01cc09333ed1480a7beb408b552c7d9e5c5fa",
    498: "5f96cd1fd85d9ad50209d9090efa9b172665aacec9f60e2ae31cefd5f1bc106f",
}
COLD = "5E5E8VS5wwiCb3Na7qBQXFsNEEJBGBQ2dxneqh7JYa9ohmkq"
HOT = "5D2QdGQ4Hz9jQ89njZ7BiyjS2pJg7538YXTcyD4bvNrpqXVK"
WALLETS = Path.home() / "Library/Application Support/Ranvier/Testnet-Issue4/wallets"
ERA = 32


def require(condition, message):
    if not condition:
        raise ValueError(message)


def emit(**record):
    print(json.dumps(record, sort_keys=True), flush=True)


def chain_hash(value):
    require(
        isinstance(value, str) and re.fullmatch(r"0x[0-9a-f]{64}", value), "expected a block or extrinsic hash"
    )
    return value


async def runtime(raw, block, *, observe=False):
    from bittensor._transport.codec import strip_option_opaque_metadata

    chain_hash(block)
    genesis, info, opaque = await asyncio.gather(
        raw.rpc_request("chain_getBlockHash", [0]),
        raw.rpc_request("state_getRuntimeVersion", [block]),
        raw.rpc_request("state_call", ["Metadata_metadata_at_version", "0x0f000000", block]),
    )
    require(raw.current_endpoint == ENDPOINT and genesis == GENESIS, "wrong endpoint or genesis")
    metadata = strip_option_opaque_metadata(bytes.fromhex(opaque.removeprefix("0x")))
    spec = info["specVersion"]
    require(metadata and metadata.startswith(b"meta\x0f"), "missing v15 metadata")
    digest = hashlib.sha256(metadata).hexdigest()
    reviewed = (
        info["specName"] == "node-subtensor"
        and info["transactionVersion"] == 2
        and METADATA.get(spec) == digest
    )
    pins = {
        "genesis": genesis,
        "spec": spec,
        "transaction": info["transactionVersion"],
        "metadata_sha256": digest,
        "reviewed": reviewed,
    }
    if observe and not reviewed:
        return pins
    require(reviewed, f"unreviewed runtime: spec {spec}, metadata {digest}")
    # The SDK can use a local metadata cache. Check its actual encoder as well as the RPC bytes.
    codec = await raw._runtimes.codec_at(block)
    require(
        codec.metadata_bytes == metadata and codec.transaction_version == 2 and codec.spec_version == spec,
        "SDK codec differs from reviewed runtime (upgrade boundary or stale cache)",
    )
    return pins


async def funds(raw, address, h):
    account = await raw.query("System", "Account", [address], h)
    return account["data"]["free"] - account["data"]["frozen"]


async def status(raw, h):
    owners, member, cold, hot = await asyncio.gather(
        raw.query_map("SubtensorModule", "SubnetOwner", [], h),
        raw.query_map("SubtensorModule", "IsNetworkMember", [HOT], h),
        funds(raw, COLD, h),
        funds(raw, HOT, h),
    )
    return {
        "coldkey": COLD,
        "hotkey": HOT,
        "cold_spendable_rao": cold,
        "hot_spendable_rao": hot,
        "owned_netuids": sorted([n async for n, key in owners if key == COLD]),
        "registered_netuids": sorted([n async for n, registered in member if registered]),
    }


def load_checkpoint(path, digest):
    try:
        cp = CheckpointManifest.from_dict(parse_reference_json(path.read_bytes()))
    except (CanonicalizationError, ValidationError) as exc:
        raise ValueError(f"invalid checkpoint manifest: {exc}") from exc
    require(cp.version == 1 and cp.digest == digest, "checkpoint version or canonical digest mismatch")
    require(
        0 < cp.netuid < 65536 and cp.entries and cp.total_transactions > 0,
        "need a nonempty Ranvier subnet checkpoint",
    )
    from bittensor._transport.codec import ss58_decode

    require(
        all(e.validator_hotkey in (HOT, ss58_decode(HOT, 42)) for e in cp.entries),
        "checkpoint validator is not the dedicated hotkey",
    )
    return cp


async def identity(raw, cp, h, *, for_weights):
    from .testnet_weights import stake_eligibility

    q = raw.query
    net = cp.netuid
    exists, subnet_owner, key_owner, uid, hot_funds = await asyncio.gather(
        q("SubtensorModule", "NetworksAdded", [net], h),
        q("SubtensorModule", "SubnetOwner", [net], h),
        q("SubtensorModule", "Owner", [HOT], h),
        q("SubtensorModule", "Uids", [net, HOT], h),
        funds(raw, HOT, h),
    )
    require(
        exists is True and subnet_owner == key_owner == COLD,
        "not the registered Ranvier-owned subnet and hotkey",
    )
    require(
        type(uid) is int and uid >= 0 and await q("SubtensorModule", "Keys", [net, uid], h) == HOT,
        "registered UID does not map to the dedicated signer",
    )
    state = {"uid": uid, "spendable_rao": hot_funds}
    if for_weights:
        permits = await q("SubtensorModule", "ValidatorPermit", [net], h)
        require(uid < len(permits) and permits[uid] is True, "validator permit missing for weights")
        state["stake"] = await stake_eligibility(raw, net, HOT, h, for_weights=True)
    return state


async def checkpoint_call(raw, cp, h):
    from bittensor.intents.commitments import commitment_info

    info, _ = commitment_info(cp.commitment_bytes().hex(), encoding="hex")
    return await raw.compose_call("Commitments", "set_commitment", {"netuid": cp.netuid, "info": info}, h)


def check_registration(row, cp, height):
    fields = row["info"]["fields"] if row else []
    payload = cp.commitment_bytes()
    # The v15 SDK renders UTF-8 BigRaw as text and non-text data as 0x hex.
    require(
        row and row["block"] == height and fields == [{"BigRaw": payload.decode()}],
        "no exact checkpoint bytes at the inclusion block",
    )


async def finalized(raw, block):
    head = await raw.get_chain_finalised_head()
    n, finalized_n = await asyncio.gather(raw.get_block_number(block), raw.get_block_number(head))
    require(
        n <= finalized_n and await raw.rpc_request("chain_getBlockHash", [n]) == block,
        "not a canonical finalized block",
    )
    return n


def dispatch(report, tx, block, height):
    i = report.extrinsic_idx
    require(
        report.extrinsic_hash == tx
        and report.block_hash == block
        and report.block_number == height
        and type(i) is int
        and i >= 0
        and report.is_success is True,
        f"unverified or failed extrinsic: {report.error_message}",
    )
    results = [
        e["event"]["event_id"]
        for e in report.triggered_events
        if e.get("extrinsic_idx") == i
        and e["event"]["module_id"] == "System"
        and e["event"]["event_id"] in ("ExtrinsicSuccess", "ExtrinsicFailed")
    ]
    require(results == ["ExtrinsicSuccess"], "missing exact extrinsic-scoped success event")


async def included_call(raw, block, tx):
    chain_hash(block)
    chain_hash(tx)
    height = await finalized(raw, block)
    await runtime(raw, block)
    report, decoded = await asyncio.gather(
        raw.resolve_extrinsic(tx, block), raw.get_block(block, ignore_decoding_errors=True)
    )
    dispatch(report, tx, block, height)
    ex = decoded.extrinsics[report.extrinsic_idx]
    require(ex and ex.get("address") == HOT and ex["extrinsic_hash"] == tx, "wrong signer or extrinsic")
    return ex["call"], height, report.extrinsic_idx


async def verify_checkpoint(raw, cp, block, tx):
    included, height, index = await included_call(raw, block, tx)
    call, row = await asyncio.gather(
        checkpoint_call(raw, cp, block), raw.query("Commitments", "CommitmentOf", [cp.netuid, HOT], block)
    )
    require(included["call_hash"] == "0x" + call.call_hash.hex(), "wrong checkpoint call")
    check_registration(row, cp, height)
    return {
        "netuid": cp.netuid,
        "checkpoint_digest": cp.digest,
        "commitment_utf8": cp.commitment_bytes().decode(),
        "hotkey": HOT,
        "extrinsic": tx,
        "index": index,
        "finalized_height": height,
        "finalized_block": block,
    }


async def verify_weights(raw, cp, args, checkpoint_height):
    from .testnet_weights import derive_weight_row, check_weights, verify_revealed_row

    plan = chain_hash(args.plan_block)
    number = await finalized(raw, plan)
    await runtime(raw, plan)
    state = await identity(raw, cp, plan, for_weights=True)
    uid = state["uid"]
    observed, height, index = await included_call(raw, args.weight_block, args.weight_tx)
    require(
        checkpoint_height <= number < height < number + ERA,
        "weight planning/inclusion heights out of order or outside mortal era",
    )
    details = await derive_weight_row(raw, cp, HOT, uid, plan)
    enabled = await raw.query("SubtensorModule", "CommitRevealWeightsEnabled", [cp.netuid], plan)
    require(
        type(enabled) is bool and not (enabled and details["consensus"] == "Null"), "unsupported weight regime"
    )
    details["method"] = "commit_timelocked_mechanism_weights" if enabled else "set_mechanism_weights"
    require(
        observed["call_module"] == "SubtensorModule" and observed["call_function"] == details["method"],
        "wrong included weight method",
    )
    if details["method"] == "set_mechanism_weights":
        call = await raw.compose_call(
            "SubtensorModule",
            details["method"],
            {
                "netuid": cp.netuid,
                "mecid": 0,
                "dests": details["uids"],
                "weights": details["weights"],
                "version_key": args.weights_version_key,
            },
            plan,
        )
        require(observed["call_hash"] == "0x" + call.call_hash.hex(), "wrong weight vector or parameters")
    else:
        # Ciphertext is randomized: read the signed bytes from the actual call instead of re-encrypting to compare.
        fields = {item["name"]: item["value"] for item in observed["call_args"]}
        require(
            fields["netuid"] == cp.netuid and fields["mecid"] == 0 and fields["commit_reveal_version"] == 4,
            "unexpected timelock target/version",
        )
        cipher = fields["commit"]
        data = (
            bytes.fromhex(cipher[2:]) if isinstance(cipher, str) and cipher.startswith("0x") else bytes(cipher)
        )
        details.update(
            ciphertext_blake2b256=hashlib.blake2b(data, digest_size=32).hexdigest(),
            reveal_round=fields["reveal_round"],
            commit_height=height,
        )
    queued_or_applied = await check_weights(raw, cp, HOT, uid, details, args.weight_block, height)
    result = {
        "extrinsic": args.weight_tx,
        "index": index,
        "finalized_block": args.weight_block,
        "height": height,
        "plan_block": plan,
        "checkpoint_digest": cp.digest,
        "readback": queued_or_applied,
    }
    if args.reveal_block:
        require(
            details["method"] == "commit_timelocked_mechanism_weights", "plaintext weights have no reveal block"
        )
        block = chain_hash(args.reveal_block)
        n = await finalized(raw, block)
        require(n > height, "reveal must follow commit")
        await runtime(raw, block)
        result["reveal"] = await verify_revealed_row(raw, cp, HOT, uid, details, block, n)
        result["reveal_block"] = block
    return result


async def checkpoint_budget(raw, cp, h):
    burn, used, max_space, initial, field = await asyncio.gather(
        raw.runtime_call("SubnetRegistrationRuntimeApi", "get_commit_burn", [cp.netuid, 0, 0], h),
        raw.query("Commitments", "UsedSpaceOf", [cp.netuid, HOT], h),
        raw.query("Commitments", "MaxSpace", [], h),
        raw.get_constant("Commitments", "InitialDeposit", h),
        raw.get_constant("Commitments", "FieldDeposit", h),
    )
    require(burn is None or burn["enabled"] is False, "legacy free commitments disabled")
    # Conservative even if the tracker is from an older epoch.
    require(
        (used["used_space"] if used else 0) + max(100, len(cp.commitment_bytes())) <= max_space,
        "commitment space budget insufficient",
    )
    return initial + field


async def operate(raw, args, cp):
    from bittensor.keyfiles import Keypair
    from bittensor._transport.codec import ss58_decode

    h = await raw.get_chain_finalised_head()
    pins = await runtime(raw, h, observe=args.cmd == "status")
    height = await raw.get_block_number(h)
    if args.cmd == "status":
        extra = (
            await status(raw, h)
            if pins["reviewed"]
            else {"blocked": "unknown runtime; storage not interpreted"}
        )
        emit(mode="read-only", block=h, height=height, **pins, **extra)
        return
    require(cp is not None, "expected a validated local checkpoint")
    if args.cmd in ("verify-checkpoint", "verify-weights") or args.action == "weights":
        receipt = await verify_checkpoint(raw, cp, args.checkpoint_block, args.checkpoint_tx)
        if args.cmd == "verify-checkpoint":
            emit(checkpoint=receipt)
            return
        if args.cmd == "verify-weights":
            emit(weights=await verify_weights(raw, cp, args, receipt["finalized_height"]))
            return
    weights = args.action == "weights"
    state = await identity(raw, cp, h, for_weights=weights)
    if weights:
        from .testnet_weights import prepare_weights

        call, details = await prepare_weights(
            raw, cp, HOT, state["uid"], h, height, version_key=args.weights_version_key
        )
        deposit = 0
    else:
        call = await checkpoint_call(raw, cp, h)
        deposit = await checkpoint_budget(raw, cp, h)
        details = {"commitment_utf8": cp.commitment_bytes().decode()}
    # Public-only key for the SDK's fee quote; no keyfile or signature used.
    public = Keypair(public_key=bytes.fromhex(ss58_decode(HOT, 42)), crypto_type=1)
    era = {"period": ERA, "current": height}
    unsigned = await raw.prepare_unsigned(call, address=HOT, era=era)
    require(
        unsigned.genesis_hash == GENESIS
        and unsigned.spec_version == pins["spec"]
        and unsigned.transaction_version == 2
        and unsigned.call_data == call.data
        and unsigned.era_block_hash == h,
        "prepared bytes target a different chain/runtime/era",
    )
    fee_info, ed = await asyncio.gather(
        raw.get_payment_info(call, public, nonce=unsigned.nonce, era=era),
        raw.get_constant("Balances", "ExistentialDeposit", h),
    )
    fee = int(fee_info["partial_fee"])
    require(state["spendable_rao"] >= fee + ed + deposit, "hotkey lacks fee, deposit and existential balance")
    release = hashlib.sha256(unsigned.payload).hexdigest()
    emit(
        mode="unsigned",
        action=args.action,
        netuid=cp.netuid,
        checkpoint_digest=cp.digest,
        coldkey=COLD,
        hotkey=HOT,
        block=h,
        height=height,
        fee_quote_rao=fee,
        deposit_bound_rao=deposit,
        call_hex=call.data.hex(),
        nonce=unsigned.nonce,
        era=era,
        payload_sha256=release,
        **pins,
        **state,
        details=details,
    )
    if args.cmd == "preview":
        return
    require(
        sys.stdin.isatty() and sys.stdout.isatty(), "submit requires the wallet owner's interactive terminal"
    )
    require(
        input(f"Confirm verified offline recovery and release only this transaction. Type RELEASE {release}: ")
        == f"RELEASE {release}",
        "owner did not release transaction",
    )
    from bittensor.wallet import Wallet

    wallet = Wallet(name="ranvier-owner", hotkey="ranvier-validator", path=str(WALLETS))
    require(
        wallet.hotkey_file.is_encrypted()
        and wallet.coldkeypub.ss58_address == COLD
        and wallet.hotkeypub.ss58_address == HOT,
        "expected dedicated encrypted hotkey and public identities",
    )
    password = getpass.getpass("Dedicated Testnet hotkey password: ")
    require(password, "no hotkey password supplied")
    signer = wallet.get_hotkey(password=password)
    del password
    require(signer.ss58_address == HOT and signer.crypto_type == 1, "decrypted signer mismatch")
    # Never roll the nonce, era or ciphertext forward after approval.
    best = await raw.get_chain_head()
    require(
        await runtime(raw, best) == pins
        and await raw.get_block_number(best) < height + ERA
        and await raw.get_account_next_index(HOT, use_cache=False) == unsigned.nonce,
        "stale approval; start again",
    )
    # Recheck mutable prerequisites after the human delay. Never silently replace the approved call.
    best_height = await raw.get_block_number(best)
    fresh = await identity(raw, cp, best, for_weights=weights)
    require(fresh["uid"] == state["uid"], "validator UID changed after approval")
    if weights:
        _, current = await prepare_weights(
            raw, cp, HOT, fresh["uid"], best, best_height, version_key=args.weights_version_key
        )
        # Re-encryption is randomized. Recheck the semantic row and the runtime-selected method;
        # only the original, reviewed ciphertext will be signed.
        dynamic = {"ciphertext_blake2b256", "reveal_round"}
        require(
            {k: v for k, v in current.items() if k not in dynamic}
            == {k: v for k, v in details.items() if k not in dynamic},
            "weight row or mechanism changed after approval",
        )
    else:
        require(await checkpoint_budget(raw, cp, best) == deposit, "deposit changed after approval")
    fresh_fee = await raw.get_payment_info(call, public, nonce=unsigned.nonce, era=era)
    require(
        int(fresh_fee["partial_fee"]) <= fee and fresh["spendable_rao"] >= fee + ed + deposit,
        "fee quote increased or balance insufficient after approval",
    )
    signature = signer.sign(unsigned.payload)
    require(public.verify(unsigned.payload, signature), "hotkey signature verification failed")
    signed = await raw.attach_signature(unsigned, signature)
    tx = chain_hash(signed.extrinsic_hash)
    emit(
        mode="about-to-submit",
        extrinsic=tx,
        notice="If interrupted, inspect the chain for this hash. Never retry blindly.",
    )
    report = await raw.submit_extrinsic(signed, wait_for_finalization=True)
    block = chain_hash(report.block_hash)
    require(report.finalized is True, "SDK watcher did not report finalization")
    n = await finalized(raw, block)
    dispatch(report, tx, block, n)
    if weights:
        from .testnet_weights import check_weights

        await runtime(raw, block)
        result = await check_weights(raw, cp, HOT, state["uid"], details, block, n)
        emit(
            action=args.action,
            extrinsic=tx,
            finalized_height=n,
            finalized_block=block,
            index=report.extrinsic_idx,
            readback=result,
        )
    else:
        emit(checkpoint=await verify_checkpoint(raw, cp, block, tx))


async def run(args):
    require(
        version("bittensor") == "11.3.7" and version("bittensor-core") == "0.1.14",
        "requires bittensor==11.3.7 and bittensor-core==0.1.14",
    )
    cp = None if args.cmd == "status" else load_checkpoint(args.manifest, args.digest)
    from bittensor._transport.interface import SubstrateConnection

    async with SubstrateConnection(ENDPOINT, fallback_urls=[], max_retries=1) as raw:
        await operate(raw, args, cp)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="read finalized public registration and funding; never open the wallet")
    for name in ("preview", "submit", "verify-checkpoint", "verify-weights"):
        p = sub.add_parser(name)
        if name in ("preview", "submit"):
            p.add_argument("action", choices=("checkpoint", "weights"))
        if name != "verify-checkpoint":
            p.add_argument("--weights-version-key", type=int, default=0)
        if name == "verify-weights":
            for flag in ("--plan-block", "--weight-block", "--weight-tx"):
                p.add_argument(flag, required=True)
            p.add_argument(
                "--reveal-block", help="exact finalized block applying the previously queued encrypted row"
            )
        p.add_argument("--manifest", type=Path, required=True)
        p.add_argument(
            "--digest", required=True, help="canonical checkpoint SHA-256 from the validator archive"
        )
        p.add_argument(
            "--checkpoint-tx",
            help="finalized checkpoint extrinsic hash (required for weights and verification)",
        )
        p.add_argument("--checkpoint-block", help="exact finalized inclusion hash for --checkpoint-tx")
    args = parser.parse_args()
    try:
        asyncio.run(run(args))
    except (ValueError, RuntimeError, OSError, LookupError) as exc:
        parser.exit(1, f"stopped: {exc}\n")


if __name__ == "__main__":
    main()
