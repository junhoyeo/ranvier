# /// script
# requires-python = ">=3.11"
# dependencies = ["eth-account==0.13.7"]
# ///
"""Read-only call to the retained no-release test vault; no accepted claim is assumed."""

import json
import sys
from pathlib import Path

import run
from eth_utils import to_checksum_address

source = json.loads(Path(sys.argv[1]).read_text())
out = Path(sys.argv[2])
run.check(not out.exists(), "use a new report path")
node = run.Node(source["container"])
run.check(
    node.name.startswith("ranvier-loop-live-")
    and node.rpc("chain_getBlockHash") == source["live_head"],
    "wrong retained head",
)
run.check(
    node.rpc("eth_chainId") == "0x2a" and node.rpc("system_health")["peers"] == 0,
    "not private chain",
)
genesis = node.rpc("chain_getBlockHash", 0)
run.check(
    node.rpc("state_getStorageHash", "0x3a636f6465", genesis) == run.CODE_HASH,
    "wrong runtime",
)
vault = to_checksum_address(source["vault"])
inbox = to_checksum_address(source["inbox"])
instance = bytes.fromhex(source["instance"][2:])
intent = bytes.fromhex(
    "7c226e9fd31b7818f7aec69e97123a3f3b25b1e9029488c9ac8424ed8138290c"
)
beneficiary = bytes([1]) * 32
# Only the intent/amount/recipient are known; height, epoch and index are placeholders for a negative call.
leaf = (
    b"ranvier/tao-obligation/leaf/v1\0"
    + instance
    + (0).to_bytes(8, "big")
    + (1).to_bytes(8, "big")
    + (0).to_bytes(8, "big")
    + intent
    + bytes([0])
    + (40000).to_bytes(8, "big")
    + beneficiary
)
payload = run.data("claim(bytes,bytes32[])", leaf, [])
before = node.get(inbox, "vaultFree()", (), ["uint256"])[0]
recipient_before = node.get(
    "0x000000000000000000000000000000000000080e",
    "getFreeBalance(bytes32)",
    (beneficiary,),
    ["uint256"],
)[0]
(result,) = node.batch(
    [
        (
            "eth_call",
            [{"from": run.ALITH.address, "to": vault, "data": payload}, "latest"],
        )
    ]
)
after = node.get(inbox, "vaultFree()", (), ["uint256"])[0]
recipient_after = node.get(
    "0x000000000000000000000000000000000000080e",
    "getFreeBalance(bytes32)",
    (beneficiary,),
    ["uint256"],
)[0]
run.check(
    "error" in result and before == after and recipient_before == recipient_after,
    "unexpected claim result",
)
run.check(node.rpc("chain_getBlockHash") == source["live_head"], "head changed")
out.write_text(
    json.dumps(
        dict(
            container=node.name,
            vault=vault,
            head=source["live_head"],
            candidate_leaf="0x" + leaf.hex(),
            calldata=payload,
            vault_before=before,
            vault_after=after,
            recipient_before=recipient_before,
            recipient_after=recipient_after,
            call_result=result,
            qualification="read-only call to immutable no-release vault; no claim engine, accepted head, spent flags or canonical leaf",
        ),
        indent=2,
    )
    + "\n"
)
