# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
"""One constructor-only native AccountId32 transport case per isolated node."""

import hashlib
import json
import sys

import rlp
from eth_abi import encode
from eth_utils import keccak, to_checksum_address
import run

case = sys.argv.pop(1)
run.check(case in ("success", "rollback", "fraction"), "unknown case")


def cases(node, genesis, report):
    if case == "rollback":
        artifact = json.loads(
            (
                run.ROOT
                / "out/NativeAccountRollbackFixture.sol/NativeAccountRollbackFixture.json"
            ).read_text()
        )
        bytecode = artifact["bytecode"]["object"]
        receipt = node.tx(
            None, bytecode + genesis[2:], True, "deploy rollback-only factory"
        )
        factory = to_checksum_address(receipt["contractAddress"])
        child = to_checksum_address(
            keccak(rlp.encode([bytes.fromhex(factory[2:]), 1]))[-20:]
        )
        source = node.get(
            run.MAPPING, "addressMapping(address)", (child,), ["bytes32"]
        )[0]
        recipient = (0x7777).to_bytes(32, "big")

        def balance(key):
            return node.get(
                "0x000000000000000000000000000000000000080e",
                "getFreeBalance(bytes32)",
                (key,),
                ["uint256"],
            )[0]

        before = (balance(source), balance(recipient))
        payload = run.data("runAndRevert()")
        (simulation,) = node.batch(
            [
                (
                    "eth_call",
                    [
                        {
                            "from": run.ALITH.address,
                            "to": factory,
                            "data": payload,
                            "value": hex(300000 * 10**9),
                            "gas": hex(10000000),
                        },
                        "latest",
                    ],
                )
            ]
        )
        reached = simulation.get("error", {}).get("data") == run.data(
            "RolledBackAfterTransfer()"
        )
        node.tx(
            factory,
            payload,
            False,
            "outer revert after native transfer",
            300000 * 10**9,
        )
        after = (balance(source), balance(recipient))
        run.check(before == after, (before, after))
        report.update(
            case=case,
            factory=factory,
            child=child,
            source=source,
            recipient=recipient,
            before=before,
            after=after,
            parent_simulation=simulation,
            reached_post_transfer_revert=reached,
            qualification="rollback qualified only if reached_post_transfer_revert is true; no proof authority",
        )
        return
    artifact = json.loads(
        (
            run.ROOT
            / "out/NativeAccountPayoutFixture.sol/NativeAccountPayoutFixture.json"
        ).read_text()
    )
    bytecode = artifact["bytecode"]["object"]
    nonce = int(node.rpc("eth_getTransactionCount", run.ALITH.address, "latest"), 16)
    predicted = to_checksum_address(
        keccak(rlp.encode([bytes.fromhex(run.ALITH.address[2:]), nonce]))[-20:]
    )
    source = node.get(
        run.MAPPING, "addressMapping(address)", (predicted,), ["bytes32"]
    )[0]
    recipient = (0x7777).to_bytes(32, "big")

    def balance(account):
        return node.get(
            "0x000000000000000000000000000000000000080e",
            "getFreeBalance(bytes32)",
            (account,),
            ["uint256"],
        )[0]

    before = (balance(source), balance(recipient))
    rollback = case == "rollback"
    value = 300000 * 10**9 + (1 if case == "fraction" else 0)
    payload = (
        bytecode
        + encode(
            ["bytes32", "uint64", "bool"],
            [bytes.fromhex(genesis[2:]), 100000, rollback],
        ).hex()
    )
    receipt = node.tx(
        None,
        payload,
        case == "success",
        "one-shot native AccountId32 transfer: " + case,
        value,
    )
    after = (balance(source), balance(recipient))
    expected = (before[0] + 200000, before[1] + 100000) if case == "success" else before
    run.check(after == expected, (before, after, expected))
    if case == "success":
        run.check(
            to_checksum_address(receipt["contractAddress"]) == predicted,
            "wrong contract address",
        )
        run.check(
            node.get(predicted, "SOURCE()", (), ["bytes32"])[0] == source,
            "wrong mapped source",
        )
    report.update(
        case=case,
        fixture=predicted,
        source=source,
        recipient=recipient,
        before=before,
        after=after,
        creation_bytecode_sha256=hashlib.sha256(
            bytes.fromhex(bytecode[2:])
        ).hexdigest(),
        qualification="constructor-only native transport; no proof or payout authority",
    )


run.cases = cases
run.main()
