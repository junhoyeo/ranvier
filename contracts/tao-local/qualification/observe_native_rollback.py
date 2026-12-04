# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
"""Require a signed private-498 receipt witnessing a post-transfer subcall rollback."""

import hashlib
import json
from eth_abi import decode
from eth_utils import keccak, to_checksum_address
import run


def observe(node, evm_genesis, report):
    artifact = json.loads(
        (
            run.ROOT
            / "out/NativeRollbackObservation.sol/NativeRollbackObservation.json"
        ).read_text()
    )
    bytecode = artifact["bytecode"]["object"]
    receipt = node.tx(
        None,
        bytecode + evm_genesis[2:],
        True,
        "deploy funded rollback observer",
        300_000 * 10**9,
    )
    observer = to_checksum_address(receipt["contractAddress"])
    source = node.get(run.MAPPING, "addressMapping(address)", (observer,), ["bytes32"])[
        0
    ]
    recipient = (0x7777).to_bytes(32, "big")
    balance_pc = "0x000000000000000000000000000000000000080e"

    def balances():
        return [
            node.get(balance_pc, "getFreeBalance(bytes32)", (account,), ["uint256"])[0]
            for account in (source, recipient)
        ]

    def bookkeeping():
        return [
            node.get(observer, "spentPosition(uint64,uint64)", (1, 0), ["bool"])[0],
            node.get(
                observer,
                "spentIntent(bytes32)",
                (keccak(text="local-native-rollback-observation"),),
                ["bool"],
            )[0],
            node.get(observer, "paid()", (), ["uint128"])[0],
        ]

    before = balances()
    marks_before = bookkeeping()
    run.check(marks_before == [False, False, 0], marks_before)
    node.tx(
        observer,
        run.data("transferThenRevert()"),
        False,
        "direct call to self-only transfer rejected",
    )
    run.check(before == [300_000, 0], before)
    tx = node.tx(
        observer,
        run.data("observe()"),
        True,
        "observe rollback in committed outer frame",
    )
    topic = (
        "0x"
        + keccak(text="Restored(bytes32,bytes32,uint256,uint256,uint256,uint256)").hex()
    )
    logs = [
        log
        for log in tx["logs"]
        if log["address"].lower() == observer.lower() and log["topics"][:1] == [topic]
    ]
    run.check(len(logs) == 1, "missing unique rollback observation")
    log = logs[0]
    run.check(
        log["topics"][1:] == ["0x" + a.hex() for a in (source, recipient)],
        "wrong indexed accounts",
    )
    observed = decode(["uint256"] * 4, bytes.fromhex(log["data"][2:]))
    after = balances()
    marks_after = bookkeeping()
    run.check(marks_after == marks_before, "bookkeeping was not reverted")
    run.check(
        observed == (300_000, 0, 200_000, 100_000) and after == before,
        (observed, after),
    )
    report.update(
        observer=observer,
        source=source,
        recipient=recipient,
        before_rao=before,
        in_reverted_frame_rao=observed[2:],
        after_rao=after,
        position_intent_paid_before=marks_before,
        position_intent_paid_after=marks_after,
        creation_bytecode_sha256=hashlib.sha256(
            bytes.fromhex(bytecode[2:])
        ).hexdigest(),
        qualification="one nested EVM call on the pinned private runtime, not a proof or redemption",
    )


run.cases = observe
run.main()
