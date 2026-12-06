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
import sys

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


def execute():
    """One non-reentrant run against pinned paths; never call before review."""
    core.run.check(native.RUN_DIR == RUN and native.DEPOSIT_EVIDENCE == EVIDENCE,
        "native run or evidence path changed")
    with (RUN / "alith-signer.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        reconcile.reject_existing_outputs(EVIDENCE)
        core.run.check(not CREATE_REPORT.exists() and not CREATE_REPORT.is_symlink(),
            "prior run requires manual recovery")
        receipt.run(CAPTURE, CREATE_REPORT)
        historical = outcome.verify(RUN, CAPTURE, EVIDENCE / "deployment.json", PROOFS)
        core.run.check(historical["block"] == outcome.BLOCK and historical["state_root"] == outcome.ROOT,
            "historical outcome mismatch")
        # receipt.run loaded the pinned modules after validating their source.
        checked = native.CheckedNode(sys.modules["native_chain"], sys.modules["live_chain"], RUN, EVIDENCE)
        snapshot = provisional._snapshot(checked)
        core.run.check(snapshot["base_nonce"] == 2, "unexpected signer nonce")
        core.write_new(EVIDENCE / "deposit-0-preflight.json", snapshot)
        prior, total = bytes(32), 0
        for index in (0, 1):
            nonce = 2 + index
            latest = int(checked.rpc("eth_getTransactionCount", core.run.ALITH.address, "latest"), 16)
            pending = int(checked.rpc("eth_getTransactionCount", core.run.ALITH.address, "pending"), 16)
            core.run.check(latest == pending == nonce, "signer nonce changed or pending")
            payload, value, digest, journal = _new_journal(index, nonce)
            context = native.DepositAuthorizationContext(2, index, digest)
            node = transport.ReviewedDepositNode(checked, context)
            result = core.tx(node, outcome.INBOX, payload, value, nonce, journal)
            core.write_new(EVIDENCE / f"deposit-{index}-tx.json", result)
            observation = _observation(node, index, result, nonce, digest, prior, total)
            core.write_new(EVIDENCE / f"deposit-{index}-observation.json", observation)
            prior = bytes.fromhex(observation["prefix_digest"][2:])
            total = observation["prefix_total"]
        return {"scope":"provisional only; requires later authenticated receipt and finality verification",
            "observations":["deposit-0-observation.json", "deposit-1-observation.json"]}
