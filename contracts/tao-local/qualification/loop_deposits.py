# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
"""Collect exact deposits for disposable local Move accounts, not settlement."""

import hashlib
import json

from eth_utils import to_checksum_address
import run

DEPOSITS = (
    (
        "sender",
        bytes.fromhex(
            "76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554"
        ),
        100000,
    ),
    (
        "sponsor",
        bytes.fromhex(
            "9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6"
        ),
        1000000000,
    ),
)


def cases(node, genesis, report):
    artifact = json.loads(
        (run.ROOT / "out/ForwardedTaoInbox.sol/ForwardedTaoInbox.json").read_text()
    )
    bytecode = artifact["bytecode"]["object"]
    policy = bytes.fromhex("11" * 32)
    receipt = node.tx(
        None,
        bytecode + genesis[2:] + policy.hex(),
        True,
        "deploy disposable forwarding inbox",
    )
    inbox = to_checksum_address(receipt["contractAddress"])
    vault = to_checksum_address(node.get(inbox, "VAULT()", (), ["address"])[0])
    instance = node.get(inbox, "instance()", (), ["bytes32"])[0]
    refund = node.get(
        run.MAPPING, "addressMapping(address)", (run.ALITH.address,), ["bytes32"]
    )[0]
    cold_vault = node.get(
        run.MAPPING, "addressMapping(address)", (vault,), ["bytes32"]
    )[0]

    def snapshot():
        count = node.get(inbox, "count()", (), ["uint64"])[0]
        digest, amount = node.get(
            inbox, "prefix(uint64)", (count,), ["bytes32", "uint128"]
        )
        vault_rao = node.get(inbox, "vaultFree()", (), ["uint256"])[0]
        return {
            "count": count,
            "digest": digest,
            "cumulative_rao": amount,
            "vault_free_rao": vault_rao,
        }

    initial = snapshot()
    run.check(
        initial
        == {"count": 0, "digest": bytes(32), "cumulative_rao": 0, "vault_free_rao": 0},
        initial,
    )
    report.update(
        inbox=inbox,
        vault=vault,
        vault_native_account=cold_vault,
        instance=instance,
        refund=refund,
        policy=policy,
        initial=initial,
        creation_bytecode_sha256=hashlib.sha256(
            bytes.fromhex(bytecode[2:])
        ).hexdigest(),
        deposits=[],
    )
    digest = bytes(32)
    cumulative = 0
    for index, (name, receiver, amount) in enumerate(DEPOSITS):
        before = snapshot()
        payload = run.data("deposit(bytes32)", receiver)
        node.tx(inbox, payload, True, "deposit to disposable " + name, amount * 10**9)
        digest = hashlib.sha256(
            b"ranvier/tao-deposit/v1\0"
            + instance
            + digest
            + index.to_bytes(8, "big")
            + receiver
            + refund
            + amount.to_bytes(8, "big")
        ).digest()
        cumulative += amount
        after = snapshot()
        run.check(
            after
            == {
                "count": index + 1,
                "digest": digest,
                "cumulative_rao": cumulative,
                "vault_free_rao": before["vault_free_rao"] + amount,
            },
            (before, after),
        )
        report["deposits"].append(
            {
                "index": index,
                "name": name,
                "receiver": receiver,
                "refund": refund,
                "amount_rao": amount,
                "value_wei": amount * 10**9,
                "calldata": payload,
                "before": before,
                "after": after,
            }
        )
    run.check(
        node.get(inbox, "prefix(uint64)", (0,), ["bytes32", "uint128"])
        == (bytes(32), 0),
        "genesis prefix changed",
    )
    report["qualification"] = (
        "private native deposits only; no Move execution, accepted proof, settlement or redemption"
    )


if __name__ == "__main__":
    run.cases = cases
    run.main()
