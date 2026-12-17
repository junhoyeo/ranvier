# SPDX-License-Identifier: AGPL-3.0-or-later
"""Apply registered proof statements to a private Subtensor test ledger."""

import hashlib
import json
from eth_abi import encode
from eth_utils import keccak

from native_receipts import (
    BASE,
    KEYS,
    Chain,
    call_data,
    check,
    checked_board,
    load_artifact,
    raw,
    statement,
)
from proof_worker import atomic_json
from native_settlement import ALITH

MARKET = BASE / "out/AutopilotNativeMarket.sol/AutopilotNativeMarket.json"


def checked_market(chain, data, registry, job, values, *, provision=False):
    """Validate the immutable market and its exact signed deployment for every fill."""
    kind = job["kind"]
    before = job["event"]["before"]
    vault_id = (
        hashlib.sha256(raw(before["instance"]) + raw(before["owner"])).digest()
        if kind == "policy"
        else values[142:174]
    )
    ledger = load_artifact(MARKET)
    root = data / "native-market" / kind
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    creation = root / "deployment.json"
    intent = raw(ledger["bytecode"]["object"]) + encode(
        ["address", "bytes32", "address", "bytes32", "uint8"],
        [registry, vault_id, before["owner"], raw(before["agent"]), 1 if kind == "policy" else 2],
    )
    if provision and not creation.exists():
        check(
            before["usdc"] == 20_000_000_000
            and before["btc"] == 6_000_000
            and before["used"] == before["actionNonce"] == 0,
            "An earlier trade must settle first",
        )
        chain.send(intent, creation)
    created = json.loads(creation.read_text())
    receipt = chain.node.rpc("eth_getTransactionReceipt", created["transactionHash"])
    tx = chain.node.rpc("eth_getTransactionByHash", created["transactionHash"])
    check(
        receipt == created
        and int(receipt["status"], 16) == 1
        and tx.get("to") is None
        and raw(tx["input"]) == intent
        and tx["from"].lower() == ALITH.address.lower(),
        "Private market deployment mismatch",
    )
    market = created["contractAddress"]

    def view(method, *args):
        return chain.call(market, ledger, method, args)[0]

    check(
        view("board").lower() == registry.lower()
        and view("owner").lower() == before["owner"].lower()
        and view("vaultId") == vault_id
        and view("agent") == raw(before["agent"])
        and view("operator").lower() == ALITH.address.lower()
        and view("kind") == (1 if kind == "policy" else 2),
        "Unexpected private ledger identity",
    )
    return market, ledger


def settle(directory, deployment, data, job, record):
    """Use only the tested private node; retain intent before any transaction."""
    kind = job["kind"]
    values, _, tx_hash = statement(job, kind, KEYS[kind])
    digest = hashlib.sha256(values).digest()
    identifier = values[:32] if kind == "policy" else values[78:110]
    before, after = (job["event"][s] for s in ("before", "after"))
    chain = Chain(directory)
    board, registry, _, _ = checked_board(chain, deployment, kind)
    check(
        record["id"] == "0x" + identifier.hex()
        and record["transaction"] == tx_hash
        and record["programKey"] == KEYS[kind]
        and record["registry"] == registry
        and chain.call(registry, board, "statements", [identifier])[0] == digest,
        "No verified receipt on this registry",
    )

    market, ledger = checked_market(chain, data, registry, job, values, provision=True)
    root = data / "native-market" / kind

    def view(method, *args):
        return chain.call(market, ledger, method, args)[0]

    def send(method, name, *args):
        return chain.send(call_data(ledger, method, args), root / (name + ".json"), to=market)

    def balances():
        return {name: view(name) for name in ("usdc", "btc", "epoch", "actionNonce", "used")}

    check(not view("settled", identifier), "Already settled; inspect the submission journal")
    current = balances()
    check(all(current[k] == before[k] for k in ("usdc", "btc")), "Wrong private market balances")
    if current["epoch"] < before["epoch"]:
        check(before["actionNonce"] == before["used"] == 0, "Unexpected first trade in an epoch")
        send(
            "openEpoch",
            "epoch-" + str(before["epoch"]),
            *(before[k] for k in ("epoch", "budget", "cap", "slippageBps", "expiresAt")),
        )
        current = balances()
    check(all(current[k] == before[k] for k in current), "Predecessor mismatch")
    if kind == "execution":
        if view("pendingPreRoot") == bytes(32):
            send("pinPreRoot", job["id"] + "-root", raw(job["preRoot"]))
        check(view("pendingPreRoot") == raw(job["preRoot"]), "Wrong pending parent")
    method = "settlePolicy" if kind == "policy" else "settleExecution"
    settled = send(method, job["id"], values)
    expected_topics = [keccak(text="Settled(bytes32,bytes32,uint64,uint64)"), identifier, digest]
    amounts = encode(["uint64", "uint64"], [job["event"]["amount"], job["event"]["output"]])
    logs = settled["logs"]
    check(
        len(logs) == 1
        and logs[0]["address"].lower() == market.lower()
        and [raw(item) for item in logs[0]["topics"]] == expected_topics
        and raw(logs[0]["data"]) == amounts,
        "Wrong private settlement event",
    )
    observed = balances()
    check(
        view("settled", identifier) and all(observed[k] == after[k] for k in observed),
        "Private ledger does not match Move balances",
    )
    maker = {"usdc": view("makerUsdc"), "btc": view("makerBtc")}
    check(
        maker["usdc"] + observed["usdc"] == 20_000_000_000 and maker["btc"] + observed["btc"] == 36_000_000,
        "Test asset supply mismatch",
    )
    if kind == "execution":
        check(view("pendingPreRoot") == bytes(32), "Consumed root is still pinned")
    summary = dict(
        status="settled-private",
        chainId=42,
        runtime=498,
        kind=kind,
        market=market,
        registry=registry,
        txHash=settled["transactionHash"],
        transaction=tx_hash,
        statementSha256=digest.hex(),
        block=int(settled["blockNumber"], 16),
        blockHash=settled["blockHash"],
        gasUsed=int(settled["gasUsed"], 16),
        balances=observed,
        makerBalances=maker,
    )
    atomic_json(root / (job["id"] + ".settled.json"), summary)
    print(json.dumps(summary, indent=2), flush=True)
