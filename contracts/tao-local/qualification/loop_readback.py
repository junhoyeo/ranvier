# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
"""Read a retained private loop chain without submitting transactions."""

import json
import sys
from pathlib import Path

from eth_abi import decode
from eth_utils import keccak, to_checksum_address
import run

source = json.loads(Path(sys.argv[1]).read_text())
out = Path(sys.argv[2])
run.check(not out.exists(), "use a new output path")
name = source["container"]
run.check(name.startswith("ranvier-loop-live-"), "unexpected container name")
network = json.loads(
    run.run(
        [*run.DOCKER, "inspect", "--format", "{{json .HostConfig.NetworkMode}}", name]
    )
)
run.check(network == "none", "container is not network-isolated")
node = run.Node(name)
genesis = node.rpc("chain_getBlockHash", 0)
code = node.rpc("state_getStorageHash", "0x3a636f6465", genesis)
run.check(
    genesis == source["substrate_genesis"]
    and code == run.CODE_HASH
    and node.rpc("eth_chainId") == "0x2a"
    and node.rpc("system_health")["peers"] == 0,
    "identity mismatch",
)
inbox = to_checksum_address(source["inbox"])
vault = to_checksum_address(node.get(inbox, "VAULT()", (), ["address"])[0])
instance = node.get(inbox, "instance()", (), ["bytes32"])[0]
count = node.get(inbox, "count()", (), ["uint64"])[0]
run.check(
    vault.lower() == source["vault"].lower()
    and "0x" + instance.hex() == source["instance"],
    "vault or instance mismatch",
)
records = []
for count_ in range(count + 1):
    digest, amount = node.get(
        inbox, "prefix(uint64)", (count_,), ["bytes32", "uint128"]
    )
    records.append(dict(count=count_, digest=digest, cumulative_rao=amount))
event_topic = "0x" + keccak(text="Deposit(uint64,bytes32,bytes32,uint64,bytes32)").hex()
events = []
for tx in source["transactions"]:
    if not tx["label"].startswith("deposit to disposable"):
        continue
    receipt = node.rpc("eth_getTransactionReceipt", tx["tx"])
    signed = node.rpc("eth_getTransactionByHash", tx["tx"])
    logs = [
        entry
        for entry in receipt["logs"]
        if entry["address"].lower() == inbox.lower()
        and entry["topics"][0].lower() == event_topic
    ]
    run.check(receipt["status"] == "0x1" and len(logs) == 1, "missing deposit log")
    log = logs[0]
    amount, digest = decode(["uint64", "bytes32"], bytes.fromhex(log["data"][2:]))
    events.append(
        dict(
            index=int(log["topics"][1], 16),
            receiver=log["topics"][2],
            refund=log["topics"][3],
            amount_rao=amount,
            digest=digest,
            tx=tx["tx"],
            calldata=signed["input"],
            value_wei=int(signed["value"], 16),
        )
    )
run.check(len(events) == count == len(source["deposits"]), "deposit count mismatch")
for index, event in enumerate(events):
    claimed = source["deposits"][index]
    run.check(
        event["index"] == index
        and event["receiver"].lower() == claimed["receiver"].lower()
        and event["refund"].lower() == claimed["refund"].lower()
        and event["amount_rao"] == claimed["amount_rao"]
        and "0x" + event["digest"].hex() == claimed["after"]["digest"].lower()
        and event["calldata"].lower() == claimed["calldata"].lower()
        and event["value_wei"] == claimed["value_wei"],
        "receipt mismatch",
    )
    run.check(
        records[index + 1]["digest"] == event["digest"]
        and records[index + 1]["cumulative_rao"] == claimed["after"]["cumulative_rao"],
        "historical prefix mismatch",
    )
head = node.rpc("chain_getBlockHash")
run.check(head == source["live_head"], "chain head changed since deposit capture")
result = dict(
    container=name,
    substrate_genesis=genesis,
    code_hash=code,
    live_head=head,
    inbox=inbox,
    vault=vault,
    instance=instance,
    vault_free_rao=node.get(inbox, "vaultFree()", (), ["uint256"])[0],
    prefixes=records,
    events=events,
    qualification="retained private chain readback only, not finality or proof",
)
out.write_text(json.dumps(result, indent=2, default=lambda b: "0x" + b.hex()) + "\n")
