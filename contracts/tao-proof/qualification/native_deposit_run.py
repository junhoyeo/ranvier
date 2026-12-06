# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7", "xxhash==3.6.0"]
# ///
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Native deposit provisional receipt reconciliation; not an authorization gate.

No command, signing or broadcasting is implemented. A provisional RPC observation is
not an authenticated deployment gate or evidence of transaction finality.
"""
import hashlib

import native_settlement as native
from native_deposit_outcome import ALITH_ACCOUNT

core = native.core
EVENT = "0x" + core.keccak(text="Deposit(uint64,bytes32,bytes32,uint64,bytes32)").hex()


def reject_existing_outputs(directory):
    """Fail closed on existing output; this helper does not recover journals."""
    names = {"deposits.json", "issuance-input.bcs"}
    core.run.check(not any(path.name in names or path.name.startswith(("deposit-0-", "deposit-1-"))
        for path in directory.iterdir()), "deposit output exists; manual read-only recovery required")


def reconcile(index, result, block, parent, expected_nonce, expected_hash, observed_refund, prior_digest, prior_total,
              count, prefix, prefix_height, before_balance, after_balance):
    """Check one supplied RPC snapshot; callers must independently anchor it.

    In particular, the previous prefix, block identity, signer mapping and
    native balances must be obtained from the checked node at the named block.
    The supplied parent is an EVM block, not an authenticated Substrate parent;
    callers must pin the Ethereum-to-Substrate block mapping independently.
    This function does not authenticate any of those inputs or permit a send.
    """
    core.run.check(type(index) is int and index in (0, 1)
        and type(expected_nonce) is int and expected_nonce >= 0, "invalid deposit index or nonce")
    receiver, amount = ((core.OWNER, 100_000), (core.SPONSOR, 1_000_000_000))[index]
    first_digest = hashlib.sha256(b"ranvier/tao-deposit/v1\0" + core.INSTANCE + bytes(32)
        + (0).to_bytes(8, "big") + core.OWNER + ALITH_ACCOUNT + (100_000).to_bytes(8, "big")).digest()
    core.run.check(observed_refund == ALITH_ACCOUNT
        and type(prior_total) is int and prior_total == (0 if index == 0 else 100_000)
        and prior_digest == (bytes(32) if index == 0 else first_digest), "invalid prior deposit state")
    digest = hashlib.sha256(b"ranvier/tao-deposit/v1\0" + core.INSTANCE + prior_digest
        + index.to_bytes(8, "big") + receiver + observed_refund + amount.to_bytes(8, "big")).digest()
    receipt, tx = result["receipt"], result["transaction"]
    tx_hash = result["hash"]
    core.run.check(isinstance(expected_hash, str) and len(expected_hash) == 66
        and tx_hash.lower() == expected_hash.lower()
        and receipt["transactionHash"].lower() == tx_hash.lower()
        and tx["hash"].lower() == tx_hash.lower()
        and int(receipt["status"], 16) == 1
        and receipt["blockHash"].lower() == tx["blockHash"].lower() == block["hash"].lower()
        and int(receipt["blockNumber"], 16) == int(tx["blockNumber"], 16) == int(block["number"], 16)
        and block["parentHash"].lower() == parent["hash"].lower()
        and int(parent["number"], 16) + 1 == int(block["number"], 16)
        and int(tx["nonce"], 16) == expected_nonce and int(tx["chainId"], 16) == 42
        and int(receipt["transactionIndex"], 16) == int(tx["transactionIndex"], 16) == 0
        and isinstance(block.get("transactions"), list)
        and [item.lower() for item in block["transactions"]] == [expected_hash.lower()]
        and receipt["from"].lower() == tx["from"].lower() == core.run.ALITH.address.lower()
        and receipt["to"].lower() == tx["to"].lower() == native.DEPOSIT_INBOX.lower()
        and int(tx["value"], 16) == amount * core.WEI_PER_RAO
        and tx["input"].lower() == core.run.data("append(bytes32)", receiver).lower(),
        "transaction or receipt mismatch")
    logs = receipt["logs"]
    core.run.check(len(logs) == 1 and logs[0]["address"].lower() == native.DEPOSIT_INBOX.lower(),
        "unexpected receipt logs")
    log = logs[0]
    topics = [EVENT, "0x" + index.to_bytes(32, "big").hex(), "0x" + receiver.hex(),
        "0x" + observed_refund.hex()]
    core.run.check([topic.lower() for topic in log["topics"]] == topics
        and log["data"].lower() == "0x" + (amount.to_bytes(32, "big") + digest).hex()
        and log.get("removed") is False and log["transactionHash"].lower() == tx_hash.lower()
        and log["blockHash"].lower() == block["hash"].lower()
        and int(log["blockNumber"], 16) == int(block["number"], 16)
        and int(log["transactionIndex"], 16) == int(tx["transactionIndex"], 16) == 0,
        "deposit event mismatch")
    core.run.check(type(count) is int and count == index + 1
        and prefix == (digest, prior_total + amount)
        and type(prefix_height) is int and prefix_height == int(block["number"], 16)
        and type(before_balance) is int and type(after_balance) is int
        and after_balance - before_balance == amount, "deposit state mismatch")
    return digest, prior_total + amount


