# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
"""Qualify only the disposable ordered inbox on the pinned isolated runtime."""

import hashlib
import json

import run


def cases(node, genesis, report):
    artifact = json.loads(
        (run.ROOT / "out/ForwardedTaoInbox.sol/ForwardedTaoInbox.json").read_text()
    )
    bytecode = artifact["bytecode"]["object"]
    policy = bytes.fromhex("11" * 32)
    receipt = node.tx(
        None, bytecode + genesis[2:] + policy.hex(), True, "deploy forwarded inbox"
    )
    from eth_utils import to_checksum_address

    vault = to_checksum_address(receipt["contractAddress"])
    receiving = to_checksum_address(node.get(vault, "VAULT()", (), ["address"])[0])
    instance = node.get(vault, "instance()", (), ["bytes32"])[0]
    refund = node.get(
        run.MAPPING, "addressMapping(address)", (run.ALITH.address,), ["bytes32"]
    )[0]
    report.update(
        intake=vault,
        vault=receiving,
        instance=instance,
        refund=refund,
        creation_bytecode_sha256=hashlib.sha256(
            bytes.fromhex(bytecode[2:])
        ).hexdigest(),
    )
    receiver = bytes.fromhex("22" * 32)
    digest = bytes(32)
    total = 0

    def snapshot():
        count = node.get(vault, "count()", (), ["uint64"])[0]
        prefix = node.get(vault, "prefix(uint64)", (count,), ["bytes32", "uint128"])
        balance = node.get(vault, "vaultFree()", (), ["uint256"])[0]
        return count, prefix, balance

    check = run.check
    check(snapshot()[:2] == (0, (bytes(32), 0)), "invalid initial prefix")
    for value in (0, 1, 100000 * 10**9 + 1):
        before = snapshot()
        node.tx(
            vault,
            run.data("deposit(bytes32)", receiver),
            False,
            "reject inexact value",
            value,
        )
        check(snapshot() == before, "rejected deposit changed state")
    for index, amount in enumerate((100000, 100001)):
        before_donation = snapshot()
        node.tx(receiving, "0x", True, "unsolicited native donation", 25000 * 10**9)
        after_donation = snapshot()
        check(
            after_donation
            == (before_donation[0], before_donation[1], before_donation[2] + 25000),
            "donation credited to prefix or failed",
        )
        node.rows[-1].update(before=before_donation, after=after_donation)
        before = snapshot()
        node.tx(
            vault,
            run.data("deposit(bytes32)", receiver),
            True,
            "append exact deposit",
            amount * 10**9,
        )
        digest = hashlib.sha256(
            b"ranvier/tao-deposit/v1\0"
            + instance
            + digest
            + index.to_bytes(8, "big")
            + receiver
            + refund
            + amount.to_bytes(8, "big")
        ).digest()
        total += amount
        after = snapshot()
        check(
            after == (index + 1, (digest, total), before[2] + amount), (before, after)
        )
        node.rows[-1].update(before=before, after=after)
    check(
        node.get(vault, "prefix(uint64)", (0,), ["bytes32", "uint128"])
        == (bytes(32), 0),
        "genesis overwritten",
    )
    report["qualification"] = (
        "deposit prefix and native balance only; no proof or payout"
    )


run.cases = cases
run.main()
