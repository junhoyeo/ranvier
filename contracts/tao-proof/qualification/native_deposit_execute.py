# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Private native deposit experiment; outputs are provisional, not qualified.

No CLI is exposed. Review and explicit authorization are required before any
caller invokes execute(). A later authenticated receipt/finality bundle is
required before treating any output as a qualified witness.
"""
import fcntl
import hashlib
import json
import sys
import time
import uuid

import native_deployment_receipt as receipt
import native_deposit_outcome as outcome
import native_deposit_provisional as provisional
import native_deposit_run as reconcile
import native_deposit_transport as transport
import native_frontier_mapping as mapping
import native_settlement as native

core = native.core
RUN = native.RUN_DIR
EVIDENCE = native.DEPOSIT_EVIDENCE
CAPTURE = RUN / "deployment-finality-8f8346d3"
PROOFS = RUN / "outcome-512-capture-205"
CREATE_REPORT = RUN / "deposit-create-receipts"


def _mapped_block(node, number, evm_hash):
    substrate = node.rpc("chain_getBlockHash", number)
    header = node.rpc("chain_getHeader", substrate)
    mapped = mapping.map_header(header, substrate, evm_hash)
    core.run.check(mapped["number"] == number, "mapped block number mismatch")
    return substrate, mapped


def _observation(node, index, result, nonce, digest, prior_digest, prior_total):
    eth_hash = result["receipt"]["blockHash"]
    block = node.rpc("eth_getBlockByHash", eth_hash, False)
    number = int(block["number"], 16)
    core.run.check(number > 0, "invalid inclusion block")
    parent = node.rpc("eth_getBlockByHash", block["parentHash"], False)
    sub, mapped = _mapped_block(node, number, eth_hash)
    parent_sub, parent_mapped = _mapped_block(node, number-1, parent["hash"])
    core.run.check(mapped["substrate_parent"] == parent_sub.lower()
        and parent["hash"].lower() == block["parentHash"].lower(), "mapped parent mismatch")
    core.run.check(mapped["transaction_hashes"] == [digest.lower()],
        "Frontier transaction list differs from signed journal")
    current, previous = hex(number), hex(number-1)
    refund = core.mapped(node, core.run.ALITH.address, current)
    count = core.call(node, outcome.INBOX, "count()", (), ["uint64"], current)[0]
    prefix = core.call(node, outcome.INBOX, "prefix(uint64)", (index+1,), ["bytes32", "uint128"], current)
    height = core.call(node, outcome.INBOX, "prefixHeight(uint64)", (index+1,), ["uint256"], current)[0]
    before = core.native_balance(node, outcome.VAULT_ACCOUNT, previous)
    after = core.native_balance(node, outcome.VAULT_ACCOUNT, current)
    core.run.check(node.rpc("chain_getBlockHash", number) == sub
        and node.rpc("chain_getBlockHash", number-1) == parent_sub,
        "block mapping changed while reading provisional state")
    next_digest, total = reconcile.reconcile(index, result, block, parent, nonce, digest,
        refund, prior_digest, prior_total, count, prefix, height, before, after)
    return {"scope":"provisional RPC observation; not authenticated or finalized",
        "index":index, "result":result, "ethereum_block":block, "ethereum_parent":parent,
        "substrate_mapping":mapped, "substrate_parent_mapping":parent_mapped,
        "refund":"0x"+refund.hex(), "prefix_digest":"0x"+next_digest.hex(),
        "prefix_total":total, "prefix_height":height, "count":count,
        "vault_before":before, "vault_after":after}


def _new_journal(index, nonce):
    receiver, amount = ((core.OWNER, 100_000), (core.SPONSOR, 1_000_000_000))[index]
    payload = core.run.data("append(bytes32)", receiver)
    value = amount * core.WEI_PER_RAO
    request = dict(chainId=42, nonce=nonce, gas=10_000_000, gasPrice=20_000_000_000,
        to=outcome.INBOX, data=payload, value=value)
    raw = bytes(core.run.ALITH.sign_transaction(request).raw_transaction)
    digest = "0x" + core.keccak(raw).hex()
    journal = EVIDENCE / f"deposit-{index}-intent.json"
    core.write_new(journal, {"chain_id":42, "sender":core.run.ALITH.address, "nonce":nonce,
        "to":outcome.INBOX, "value":value,
        "input_sha256":hashlib.sha256(bytes.fromhex(payload[2:])).hexdigest(),
        "signed_raw":"0x"+raw.hex(), "signed_tx_hash":digest})
    return payload, value, digest, journal


def _inventory():
    """Accept only a contiguous retained run; never remove any artifact."""
    known = {"deposit-0-preflight.json", "deposit-0-preflight-sha256.json"}
    known.update(f"deposit-{i}-{kind}.json" for i in (0, 1)
        for kind in ("intent", "tx", "observation"))
    present = set()
    for path in EVIDENCE.iterdir():
        if path.name.startswith(("deposit-0-", "deposit-1-")):
            core.run.check(path.name in known and path.is_file() and not path.is_symlink(), "orphan deposit output")
            present.add(path.name)
        elif path.name in ("deposits.json", "issuance-input.bcs"):
            raise ValueError("finalized or orphan output already exists")
    for i in (0, 1):
        intent = f"deposit-{i}-intent.json"
        for kind in ("tx", "observation"):
            core.run.check(f"deposit-{i}-{kind}.json" not in present or intent in present,
                "orphan deposit evidence")
        core.run.check(f"deposit-{i}-observation.json" not in present or f"deposit-{i}-tx.json" in present,
            "orphan observation")
    core.run.check(not present or {"deposit-0-preflight.json", "deposit-0-preflight-sha256.json"} <= present,
        "incomplete retained preflight")
    core.run.check("deposit-1-intent.json" not in present or "deposit-0-observation.json" in present,
        "second intent without first reconciliation")
    return present


def _validate_journal(index):
    journal = EVIDENCE / f"deposit-{index}-intent.json"
    payload = core.run.data("append(bytes32)", (core.OWNER, core.SPONSOR)[index])
    value = (100_000, 1_000_000_000)[index] * core.WEI_PER_RAO
    intent_bytes = journal.read_bytes()
    intent = json.loads(intent_bytes)
    digest = native.verify_signed_deposit_intent(intent_bytes, signer=core.run.ALITH.address,
        chain_id=42, nonce=2+index, inbox=outcome.INBOX, value=value,
        calldata=bytes.fromhex(payload[2:]), gas_price=20_000_000_000, gas=10_000_000)
    native.verify_dev_raw(intent["signed_raw"], EVIDENCE,
        deposit_context=native.DepositAuthorizationContext(2,index,digest))
    return intent["signed_raw"], digest


def _receipt_result(node, digest):
    tx = node.rpc("eth_getTransactionByHash", digest)
    receipt_value = node.rpc("eth_getTransactionReceipt", digest)
    core.run.check(tx is not None and receipt_value is not None
        and tx.get("blockHash") is not None and receipt_value.get("blockHash") is not None,
        "transaction unknown or pending; do not rebroadcast")
    core.run.check(int(receipt_value["status"], 16) == 1, "transaction reverted")
    return {"hash":digest, "receipt":receipt_value, "transaction":tx}


def _wait_new_receipt(node, digest):
    """Poll only a just-sent hash; never sign or send during the wait."""
    deadline = time.monotonic() + 180
    while True:
        tx = node.rpc("eth_getTransactionByHash", digest)
        receipt_value = node.rpc("eth_getTransactionReceipt", digest)
        if receipt_value is not None and receipt_value.get("status") is not None:
            core.run.check(int(receipt_value["status"], 16) == 1, "transaction reverted")
        if (tx is not None and receipt_value is not None and receipt_value.get("status") is not None
                and tx.get("blockHash") is not None and receipt_value.get("blockHash") is not None):
            return {"hash":digest, "receipt":receipt_value, "transaction":tx}
        core.run.check(time.monotonic() < deadline, "receipt timed out; recover by fixed hash")
        time.sleep(1)


def _check_first_live(node, observation):
    # Re-read the current state after revalidating the first inclusion; stored
    # observation bytes alone cannot authorize a second transaction.
    block = node.rpc("eth_getBlockByNumber", "latest", False)
    number = int(block["number"], 16)
    substrate, mapped = _mapped_block(node, number, block["hash"])
    at = hex(number)
    refund = core.mapped(node, core.run.ALITH.address, at)
    count = core.call(node, outcome.INBOX, "count()", (), ["uint64"], at)[0]
    prefix = core.call(node, outcome.INBOX, "prefix(uint64)", (1,), ["bytes32", "uint128"], at)
    height = core.call(node, outcome.INBOX, "prefixHeight(uint64)", (1,), ["uint256"], at)[0]
    balance = core.native_balance(node, outcome.VAULT_ACCOUNT, at)
    latest = int(node.rpc("eth_getTransactionCount", core.run.ALITH.address, "latest"), 16)
    pending = int(node.rpc("eth_getTransactionCount", core.run.ALITH.address, "pending"), 16)
    core.run.check(node.rpc("chain_getBlockHash", number) == substrate
        and refund == outcome.ALITH_ACCOUNT and count == 1
        and prefix == (bytes.fromhex(observation["prefix_digest"][2:]), observation["prefix_total"])
        and height == observation["prefix_height"] and balance == observation["vault_after"]
        and latest == pending == 3, "current state differs from reconciled first deposit")


def execute():
    """Recover fixed journal hashes read-only; never retry an uncertain send."""
    core.run.check(native.RUN_DIR == RUN and native.DEPOSIT_EVIDENCE == EVIDENCE,
        "native run or evidence path changed")
    with (RUN / "alith-signer.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        present = _inventory()
        preflight = EVIDENCE / "deposit-0-preflight.json"
        seal_path = EVIDENCE / "deposit-0-preflight-sha256.json"
        if present:
            data = preflight.read_bytes()
            seal = json.loads(seal_path.read_bytes())
            core.run.check(seal == {"sha256":hashlib.sha256(data).hexdigest(),
                "run_identity":native.RUN_ID, "historical_block":outcome.BLOCK,
                "deployment_manifest_sha256":outcome.MANIFEST_SHA256}, "preflight bytes or pins changed")
            snapshot = json.loads(data)
            core.run.check(type(snapshot.get("base_nonce")) is int and snapshot["base_nonce"] == 2,
                "invalid retained preflight")
        for index in (0, 1):
            if f"deposit-{index}-intent.json" in present:
                _validate_journal(index)
            for kind in ("tx", "observation"):
                name = f"deposit-{index}-{kind}.json"
                if name in present:
                    core.run.check(isinstance(json.loads((EVIDENCE / name).read_bytes()), dict),
                        "invalid retained evidence")
        # Reverify CREATE every time, without trusting any prior summary.
        receipt.run(CAPTURE, RUN / ("deposit-create-receipts-" + uuid.uuid4().hex))
        historical = outcome.verify(RUN, CAPTURE, EVIDENCE / "deployment.json", PROOFS)
        core.run.check(historical["block"] == outcome.BLOCK and historical["state_root"] == outcome.ROOT,
            "historical outcome mismatch")
        checked = native.CheckedNode(sys.modules["native_chain"], sys.modules["live_chain"], RUN, EVIDENCE)
        if not present:
            snapshot = provisional._snapshot(checked)
            core.run.check(type(snapshot.get("base_nonce")) is int and snapshot["base_nonce"] == 2,
                "unexpected signer nonce")
            core.write_new(preflight, snapshot)
            core.write_new(seal_path, {"sha256":hashlib.sha256(preflight.read_bytes()).hexdigest(),
                "run_identity":native.RUN_ID, "historical_block":outcome.BLOCK,
                "deployment_manifest_sha256":outcome.MANIFEST_SHA256})
        elif "deposit-0-intent.json" not in present:
            # A crash before the first intent still requires a fresh empty-state check.
            core.run.check(provisional._snapshot(checked)["base_nonce"] == 2, "unexpected signer nonce")
        prior, total = bytes(32), 0
        for index in (0, 1):
            intent_path = EVIDENCE / f"deposit-{index}-intent.json"
            if index == 1 and not intent_path.exists():
                _check_first_live(checked, observation)
            if not intent_path.exists():
                nonce = 2 + index
                latest = int(checked.rpc("eth_getTransactionCount", core.run.ALITH.address, "latest"), 16)
                pending = int(checked.rpc("eth_getTransactionCount", core.run.ALITH.address, "pending"), 16)
                core.run.check(latest == pending == nonce, "signer nonce changed or pending")
                _new_journal(index, nonce)
                raw, digest = _validate_journal(index)
                node = transport.ReviewedDepositNode(checked, native.DepositAuthorizationContext(2,index,digest))
                sent = node.rpc("eth_sendRawTransaction", raw)
                core.run.check(isinstance(sent, str) and sent.lower() == digest, "broadcast hash mismatch")
                result = _wait_new_receipt(checked, digest)
            else:
                _, digest = _validate_journal(index)
                result = _receipt_result(checked, digest)
            core.write_same_or_new(EVIDENCE / f"deposit-{index}-tx.json", result)
            observation = _observation(checked, index, result, 2+index, digest, prior, total)
            if index == 1:
                core.run.check(int(observation["ethereum_block"]["number"], 16)
                    > int(first_observation["ethereum_block"]["number"], 16),
                    "deposits in same or reversed blocks")
            else:
                first_observation = observation
            core.write_same_or_new(EVIDENCE / f"deposit-{index}-observation.json", observation)
            prior = bytes.fromhex(observation["prefix_digest"][2:])
            total = observation["prefix_total"]
        return {"scope":"provisional only; requires later authenticated receipt and finality verification",
            "observations":["deposit-0-observation.json", "deposit-1-observation.json"]}
